"""Build the attack-surface graph: external actors -> entry points -> exported components -> app."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field

from d3x_core.domain.entities import AppPackage, Component, Finding, Severity
from d3x_core.domain.graph import AttackSurfaceGraph, GraphEdge, GraphNode, GraphNodeKind
from d3x_core.services.security_scanner import is_strong_permission

ATTACKER_ID = "actor:apps"
BROWSER_ID = "actor:browser"
APP_ID = "app"

_NOISY_ACTIONS = {"android.intent.action.MAIN", "android.intent.action.VIEW"}


MAX_ENTRIES_PER_COMPONENT = 5


@dataclass(frozen=True, slots=True)
class _Entry:
    key: str
    label: str
    subtitle: str
    kind: str  # uri | action | authority | more
    browser: bool = False
    detail: list[str] = field(default_factory=list)


def _component_entries(comp: Component) -> list[_Entry]:
    """Entry points of one component, collapsed to scheme://host so path patterns don't explode the graph."""
    out: dict[str, _Entry] = {}
    links: dict[str, list[str]] = {}
    for f in comp.intent_filters:
        if not f.is_deep_link:
            continue
        for scheme in f.schemes:
            for host in f.hosts or ("*",):
                base = f"{scheme}://{host}"
                links.setdefault(base, []).extend(f"{base}{p}" for p in (f.paths or ("",)))
    for base, uris in links.items():
        scheme = base.split("://", 1)[0]
        out[f"uri:{base}"] = _Entry(
            key=base,
            label=base,
            subtitle="deep link" if scheme not in ("file", "content") else f"{scheme} handler",
            kind="uri",
            browser=scheme not in ("file", "content"),
            detail=sorted(set(uris))[:20],
        )
    for action in comp.actions:
        if action not in _NOISY_ACTIONS:
            out[f"act:{action}"] = _Entry(
                key=action,
                label=action.replace("android.intent.action.", "…action."),
                subtitle="intent action",
                kind="action",
                detail=[action],
            )
    for authority in comp.authorities:
        out[f"auth:{authority}"] = _Entry(
            key=authority, label=f"content://{authority}", subtitle="content provider", kind="authority"
        )
    return list(out.values())


def _nid(prefix: str, value: str) -> str:
    return f"{prefix}:{hashlib.sha1(value.encode(), usedforsecurity=False).hexdigest()[:12]}"


def _max_severity(findings: list[Finding]) -> Severity | None:
    return max((f.severity for f in findings), key=lambda s: s.rank, default=None)


def build_attack_surface(
    package: AppPackage, findings: list[Finding], *, include_internal: bool = False
) -> AttackSurfaceGraph:
    by_component: dict[str, list[Finding]] = {}
    for f in findings:
        if f.component:
            by_component.setdefault(f.component, []).append(f)

    nodes: dict[str, GraphNode] = {}
    edges: dict[str, GraphEdge] = {}

    def edge(source: str, target: str, label: str | None = None, dangerous: bool = False) -> None:
        eid = f"{source}->{target}"
        if eid not in edges:
            edges[eid] = GraphEdge(id=eid, source=source, target=target, label=label, dangerous=dangerous)

    nodes[APP_ID] = GraphNode(
        id=APP_ID,
        kind=GraphNodeKind.APP,
        label=package.package_name,
        subtitle=f"v{package.version_name or '?'} · target {package.target_sdk or '?'}",
        severity=_max_severity(findings),
        data={"min_sdk": package.min_sdk, "debuggable": package.debuggable},
    )
    nodes[ATTACKER_ID] = GraphNode(
        id=ATTACKER_ID, kind=GraphNodeKind.ACTOR, label="Malicious app", subtitle="explicit / implicit intents"
    )

    components: list[Component] = [c for c in package.components if c.enabled and (c.exported or include_internal)]
    for comp in components:
        comp_findings = by_component.get(comp.name, [])
        guarded = is_strong_permission(comp.permission, package)
        cid = _nid("cmp", comp.name)
        nodes[cid] = GraphNode(
            id=cid,
            kind=GraphNodeKind.COMPONENT,
            label=comp.short_name,
            subtitle=comp.type.value,
            severity=_max_severity(comp_findings),
            data={
                "name": comp.name,
                "type": comp.type.value,
                "exported": comp.exported,
                "permission": comp.permission,
                "guarded": guarded,
                "authorities": list(comp.authorities),
                "launcher": any(f.is_launcher for f in comp.intent_filters),
                "finding_ids": [f.id for f in comp_findings],
            },
        )
        edge(cid, APP_ID)
        if not comp.exported:
            continue

        dangerous = not guarded and bool(comp_findings)
        entries = _component_entries(comp)
        if not entries:
            edge(ATTACKER_ID, cid, label="explicit intent", dangerous=dangerous)
            continue

        shown, hidden = entries[:MAX_ENTRIES_PER_COMPONENT], entries[MAX_ENTRIES_PER_COMPONENT:]
        if hidden:
            # Collapse the long tail into one node so wide apps stay readable.
            shown = [
                *shown[: MAX_ENTRIES_PER_COMPONENT - 1],
                _Entry(
                    key=f"more:{comp.name}",
                    label=f"+{len(hidden) + 1} more entry points",
                    subtitle=comp.short_name,
                    kind="more",
                    browser=any(e.browser for e in entries[MAX_ENTRIES_PER_COMPONENT - 1 :]),
                    detail=[e.label for e in entries[MAX_ENTRIES_PER_COMPONENT - 1 :]],
                ),
            ]
        for entry in shown:
            eid = _nid(entry.kind, entry.key)
            nodes.setdefault(
                eid,
                GraphNode(
                    id=eid,
                    kind=GraphNodeKind.ENTRY,
                    label=entry.label,
                    subtitle=entry.subtitle,
                    data={"entry": entry.kind, "detail": entry.detail},
                ),
            )
            if entry.browser:
                if BROWSER_ID not in nodes:
                    nodes[BROWSER_ID] = GraphNode(
                        id=BROWSER_ID,
                        kind=GraphNodeKind.ACTOR,
                        label="Web / Browser",
                        subtitle="links, QR codes, redirects",
                    )
                edge(BROWSER_ID, eid)
            edge(ATTACKER_ID, eid)
            edge(eid, cid, dangerous=dangerous)

    return AttackSurfaceGraph(nodes=list(nodes.values()), edges=list(edges.values()))
