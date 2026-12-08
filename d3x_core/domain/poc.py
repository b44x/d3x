"""Proof-of-concept invocations for exported components."""

from __future__ import annotations

from pydantic import BaseModel, Field

from d3x_core.domain.entities import ComponentType


class IntentExtra(BaseModel):
    """An extra (or deep-link query parameter) the component reads, recovered from its decompiled code."""

    key: str
    type: str = Field(
        description="string, int, bool, long, float, string_list, parcelable, serializable, bundle, query"
    )
    value: str | None = Field(default=None, description="Payload used in the generated commands.")


class PocCommand(BaseModel):
    label: str
    command: str


class ComponentPoc(BaseModel):
    component: str
    type: ComponentType
    permission: str | None = None
    guarded: bool = False
    extras: list[IntentExtra] = Field(default_factory=list)
    commands: list[PocCommand] = Field(default_factory=list)
    kotlin: str = Field(default="", description="Equivalent call from an attacker app.")
    notes: list[str] = Field(default_factory=list)
