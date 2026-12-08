"""Attack surface graph value objects (rendered by the web UI with @xyflow/react)."""

from __future__ import annotations

from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field

from d3x_core.domain.entities import Severity


class GraphNodeKind(StrEnum):
    ACTOR = "actor"  # external attacker / browser
    ENTRY = "entry"  # intent-filter entry point: action or URI scheme
    COMPONENT = "component"
    APP = "app"


class GraphNode(BaseModel):
    id: str
    kind: GraphNodeKind
    label: str
    subtitle: str | None = None
    severity: Severity | None = None
    data: dict[str, Any] = Field(default_factory=dict)


class GraphEdge(BaseModel):
    id: str
    source: str
    target: str
    label: str | None = None
    dangerous: bool = False


class AttackSurfaceGraph(BaseModel):
    nodes: list[GraphNode] = Field(default_factory=list)
    edges: list[GraphEdge] = Field(default_factory=list)
