from __future__ import annotations

import pytest

from d3x_core.adapters.extractors.manifest_parser import parse_manifest
from d3x_core.domain.entities import AppPackage, ComponentType
from d3x_core.domain.errors import ExtractionError


def test_basic_metadata(package: AppPackage) -> None:
    assert package.package_name == "com.example.vuln"
    assert (package.version_name, package.version_code) == ("2.3.1", "42")
    assert (package.min_sdk, package.target_sdk) == (21, 29)
    assert package.debuggable is True
    assert package.allow_backup is True  # platform default when absent
    assert package.uses_cleartext_traffic is True
    assert package.application_class == "com.example.vuln.App"


def test_components_and_export_resolution(package: AppPackage) -> None:
    by_name = {c.name: c for c in package.components}
    assert by_name["com.example.vuln.MainActivity"].exported  # implicit via intent-filter
    assert not by_name["com.example.vuln.MainActivity"].exported_explicit
    assert by_name["com.example.vuln.SyncService"].type is ComponentType.SERVICE
    assert not by_name["androidx.core.content.FileProvider"].exported
    provider = by_name["com.example.vuln.DataProvider"]
    assert provider.authorities == ("com.example.vuln.data",)
    assert provider.grant_uri_permissions
    deep = by_name["com.example.vuln.DeepLinkActivity"]
    assert "vulnapp://open" in deep.deep_links
    assert "https://vuln.example.com/pay" in deep.deep_links


def test_permissions(package: AppPackage) -> None:
    dangerous = {p.name for p in package.uses_permissions if p.dangerous}
    assert dangerous == {"android.permission.READ_SMS", "android.permission.CAMERA"}
    assert package.declared_permission("com.example.vuln.permission.SIG").protection_level == "signature"


def test_rejects_xml_bombs() -> None:
    bomb = '<?xml version="1.0"?><!DOCTYPE m [<!ENTITY a "aaaa"><!ENTITY b "&a;&a;&a;">]><manifest>&b;</manifest>'
    with pytest.raises(ExtractionError):
        parse_manifest(bomb, file_name="x.apk", sha256="", size_bytes=0)


def test_rejects_non_manifest() -> None:
    with pytest.raises(ExtractionError):
        parse_manifest("<html/>", file_name="x.apk", sha256="", size_bytes=0)
