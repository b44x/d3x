"""Compare two analyses of an app: what a new version opens up, and what it fixes.

Findings are matched without line numbers, which move with every edit. A finding counts as
unchanged when the same rule fires on the same component and file with the same code, or,
failing that, the same code in another file (a moved class) or the same rule and title in the
same file (an edited line). LLM findings are left out: two runs on the same code differ.
"""

from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Callable, Hashable
from difflib import SequenceMatcher

from d3x_core.domain.diff import (
    Change,
    ComponentChange,
    FieldChange,
    FindingChange,
    PermissionChange,
    ReportDiff,
    VersionInfo,
)
from d3x_core.domain.entities import AppPackage, Component, ComponentType, Finding, FindingSource, Permission
from d3x_core.domain.jobs import AnalysisReport
from d3x_core.services.security_scanner import is_strong_permission


def _info(report: AnalysisReport) -> VersionInfo:
    p = report.package
    return VersionInfo(
        job_id=report.job_id,
        package_name=p.package_name,
        file_name=p.file_name,
        sha256=p.sha256,
        version_name=p.version_name,
        version_code=p.version_code,
        target_sdk=p.target_sdk,
        risk_score=report.risk_score,
        counts=report.counts,
    )


def _code(value: str | None) -> int | None:
    try:
        return int(value) if value else None
    except ValueError:
        return None


# --- app-wide settings --------------------------------------------------------------


def _fmt(value: object) -> str | None:
    if value is None:
        return None
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def _settings(old: AppPackage, new: AppPackage) -> list[FieldChange]:
    def lower(a: int | None, b: int | None) -> bool:
        return a is not None and b is not None and b < a

    checks: list[tuple[str, object, object, bool]] = [
        ("debuggable", old.debuggable, new.debuggable, new.debuggable),
        ("testOnly", old.test_only, new.test_only, new.test_only),
        ("allowBackup", old.allow_backup, new.allow_backup, new.allow_backup is not False),
        (
            "usesCleartextTraffic",
            old.uses_cleartext_traffic,
            new.uses_cleartext_traffic,
            new.uses_cleartext_traffic is True,
        ),
        (
            "networkSecurityConfig",
            old.network_security_config,
            new.network_security_config,
            new.network_security_config is None,
        ),
        ("minSdk", old.min_sdk, new.min_sdk, lower(old.min_sdk, new.min_sdk)),
        ("targetSdk", old.target_sdk, new.target_sdk, lower(old.target_sdk, new.target_sdk)),
        ("application", old.application_class, new.application_class, False),
    ]
    return [
        FieldChange(field=name, before=_fmt(a), after=_fmt(b), worse=worse) for name, a, b, worse in checks if a != b
    ]


# --- components ---------------------------------------------------------------------


def _reachable(c: Component, pkg: AppPackage) -> bool:
    """Exported, enabled and not behind a permission other apps cannot get."""
    if not (c.exported and c.enabled):
        return False
    if c.type is ComponentType.PROVIDER:
        read = c.read_permission or c.permission
        write = c.write_permission or c.permission
        return not (is_strong_permission(read, pkg) and is_strong_permission(write, pkg))
    return not is_strong_permission(c.permission, pkg)


def _set_diff(label: str, before: set[str], after: set[str]) -> list[str]:
    out = [f"{label} added: {v}" for v in sorted(after - before)]
    out += [f"{label} removed: {v}" for v in sorted(before - after)]
    return out


def _component_change(a: Component, b: Component, old: AppPackage, new: AppPackage) -> ComponentChange | None:
    details: list[str] = []
    if a.exported != b.exported:
        details.append(f"exported: {_fmt(a.exported)} → {_fmt(b.exported)}")
    if a.enabled != b.enabled:
        details.append(f"enabled: {_fmt(a.enabled)} → {_fmt(b.enabled)}")
    for attr, label in (
        ("permission", "permission"),
        ("read_permission", "readPermission"),
        ("write_permission", "writePermission"),
    ):
        x, y = getattr(a, attr), getattr(b, attr)
        if x != y:
            details.append(f"{label}: {x or '—'} → {y or '—'}")
    if a.grant_uri_permissions != b.grant_uri_permissions:
        details.append(f"grantUriPermissions: {_fmt(a.grant_uri_permissions)} → {_fmt(b.grant_uri_permissions)}")
    for attr, label in (("launch_mode", "launchMode"), ("task_affinity", "taskAffinity")):
        x, y = getattr(a, attr), getattr(b, attr)
        if x != y:
            details.append(f"{label}: {x or '—'} → {y or '—'}")
    details += _set_diff("authority", set(a.authorities), set(b.authorities))
    details += _set_diff("deep link", set(a.deep_links), set(b.deep_links))
    details += _set_diff("action", set(a.actions), set(b.actions))
    if not details:
        return None
    was, now = _reachable(a, old), _reachable(b, new)
    worse = now and (
        not was
        or bool(set(b.deep_links) - set(a.deep_links))
        or bool(set(b.actions) - set(a.actions))
        or (b.grant_uri_permissions and not a.grant_uri_permissions)
    )
    return ComponentChange(
        name=b.name,
        type=b.type,
        change=Change.CHANGED,
        exported_before=a.exported and a.enabled,
        exported_after=b.exported and b.enabled,
        reachable=now,
        details=details,
        worse=worse,
    )


def _describe(c: Component) -> list[str]:
    out: list[str] = []
    if c.exported and c.enabled:
        out.append("exported" + (f", permission {c.permission}" if c.permission else ""))
    out += [f"deep link: {u}" for u in c.deep_links]
    out += [f"action: {a}" for a in c.actions if not a.startswith("android.intent.action.MAIN")]
    out += [f"authority: {a}" for a in c.authorities]
    return out


def _components(old: AppPackage, new: AppPackage) -> list[ComponentChange]:
    before = {c.name: c for c in old.components}
    after = {c.name: c for c in new.components}
    out: list[ComponentChange] = []
    for name in sorted(after.keys() - before.keys()):
        c = after[name]
        out.append(
            ComponentChange(
                name=name,
                type=c.type,
                change=Change.ADDED,
                exported_before=False,
                exported_after=c.exported and c.enabled,
                reachable=_reachable(c, new),
                details=_describe(c),
                worse=_reachable(c, new),
            )
        )
    for name in sorted(before.keys() - after.keys()):
        c = before[name]
        out.append(
            ComponentChange(
                name=name,
                type=c.type,
                change=Change.REMOVED,
                exported_before=c.exported and c.enabled,
                exported_after=False,
                details=_describe(c),
            )
        )
    for name in sorted(before.keys() & after.keys()):
        if (cc := _component_change(before[name], after[name], old, new)) is not None:
            out.append(cc)
    # Changes another app can reach first, then exported ones, then the rest.
    out.sort(key=lambda c: (not c.worse, not (c.exported_after or c.exported_before), c.change.value, c.name))
    return out


# --- permissions --------------------------------------------------------------------


def _perm_changes(before: list[Permission], after: list[Permission], declared: bool) -> list[PermissionChange]:
    a = {p.name: p for p in before}
    b = {p.name: p for p in after}
    out = [
        PermissionChange(name=n, change=Change.ADDED, dangerous=b[n].dangerous, declared=declared)
        for n in sorted(b.keys() - a.keys())
    ]
    out += [
        PermissionChange(name=n, change=Change.REMOVED, dangerous=a[n].dangerous, declared=declared)
        for n in sorted(a.keys() - b.keys())
    ]
    for n in sorted(a.keys() & b.keys()):
        x, y = a[n], b[n]
        details = []
        if (x.protection_level or "normal") != (y.protection_level or "normal"):
            details.append(f"protectionLevel: {x.protection_level or 'normal'} → {y.protection_level or 'normal'}")
        if x.max_sdk != y.max_sdk:
            details.append(f"maxSdkVersion: {x.max_sdk or '—'} → {y.max_sdk or '—'}")
        if details:
            out.append(
                PermissionChange(
                    name=n, change=Change.CHANGED, dangerous=y.dangerous, declared=declared, details=details
                )
            )
    return out


# --- findings -----------------------------------------------------------------------

_WS = re.compile(r"\s+")


def _norm(text: str | None) -> str:
    return _WS.sub(" ", text or "").strip()


_KEYS: tuple[Callable[[Finding], Hashable], ...] = (
    lambda f: (f.rule_id, f.component, f.file, _norm(f.evidence) or f.title),
    lambda f: (f.rule_id, f.component, _norm(f.evidence) or f.title),
    lambda f: (f.rule_id, f.component, f.file, f.title),
)


def _match(old: list[Finding], new: list[Finding]) -> tuple[list[Finding], list[Finding], int]:
    """Pair findings pass by pass; what is left on each side is fixed or new."""
    left_old, left_new, same = list(old), list(new), 0
    for key in _KEYS:
        pool: dict[Hashable, list[Finding]] = defaultdict(list)
        for f in left_old:
            pool[key(f)].append(f)
        unmatched: list[Finding] = []
        for f in left_new:
            bucket = pool.get(key(f))
            if bucket:
                # Several candidates: keep the one whose code reads most alike.
                ev = _norm(f.evidence)
                best = max(
                    range(len(bucket)), key=lambda i: SequenceMatcher(None, ev, _norm(bucket[i].evidence)).ratio()
                )
                bucket.pop(best)
                same += 1
            else:
                unmatched.append(f)
        left_new = unmatched
        left_old = [f for bucket in pool.values() for f in bucket]
    return left_old, left_new, same


def diff_reports(base: AnalysisReport, head: AnalysisReport) -> ReportDiff:
    """What changed from ``base`` (older) to ``head`` (newer)."""
    old, new = base.package, head.package

    def keep(f: Finding) -> bool:
        return f.source is not FindingSource.LLM

    old_findings = [f for f in base.findings if keep(f)]
    new_findings = [f for f in head.findings if keep(f)]
    fixed, added, same = _match(old_findings, new_findings)
    by_rank = lambda f: (-f.severity.rank, f.rule_id, f.file or "", f.line or 0)  # noqa: E731
    changes = [FindingChange(change=Change.ADDED, finding=f) for f in sorted(added, key=by_rank)]
    changes += [FindingChange(change=Change.REMOVED, finding=f) for f in sorted(fixed, key=by_rank)]

    links_old = {u for c in old.components if c.exported and c.enabled for u in c.deep_links}
    links_new = {u for c in new.components if c.exported and c.enabled for u in c.deep_links}
    code_old, code_new = _code(old.version_code), _code(new.version_code)

    return ReportDiff(
        base=_info(base),
        head=_info(head),
        same_package=old.package_name == new.package_name,
        downgrade=code_old is not None and code_new is not None and code_new < code_old,
        settings=_settings(old, new),
        components=_components(old, new),
        permissions=_perm_changes(old.uses_permissions, new.uses_permissions, declared=False)
        + _perm_changes(old.declared_permissions, new.declared_permissions, declared=True),
        deep_links_added=sorted(links_new - links_old),
        deep_links_removed=sorted(links_old - links_new),
        native_libs_added=sorted(set(new.native_libs) - set(old.native_libs)),
        native_libs_removed=sorted(set(old.native_libs) - set(new.native_libs)),
        findings=changes,
        unchanged_findings=same,
        ai_findings_ignored=sum(1 for f in [*base.findings, *head.findings] if not keep(f)),
    )
