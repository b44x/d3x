from __future__ import annotations

from pathlib import Path

import pytest

from d3x_core.adapters.extractors.manifest_parser import parse_manifest
from d3x_core.domain.entities import AppPackage

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture
def manifest_xml() -> str:
    return (FIXTURES / "AndroidManifest.xml").read_text()


@pytest.fixture
def package(manifest_xml: str) -> AppPackage:
    return parse_manifest(manifest_xml, file_name="vuln.apk", sha256="0" * 64, size_bytes=1234)


@pytest.fixture
def sources_dir() -> Path:
    return FIXTURES / "sources"
