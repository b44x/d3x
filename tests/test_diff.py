"""Version diff: manifest changes, finding matching without line numbers, CLI and API."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from d3x_core.domain.diff import Change
from d3x_core.domain.entities import (
    AppPackage,
    Component,
    ComponentType,
    Finding,
    FindingCategory,
    FindingSource,
    IntentFilter,
    Permission,
    Severity,
)
from d3x_core.domain.jobs import AnalysisReport
from d3x_core.services.report_diff import diff_reports

VIEW = "android.intent.action.VIEW"
BROWSABLE = "android.intent.category.BROWSABLE"


def _pkg(version: str, code: str, components: list[Component], perms: list[str], **kw: object) -> AppPackage:
    return AppPackage(
        package_name="com.example.app",
        file_name=f"app-{version}.apk",
        sha256=code * 8,
        size_bytes=1,
        version_name=version,
        version_code=code,
        min_sdk=24,
        target_sdk=34,
        components=components,
        uses_permissions=[Permission(name=p, dangerous=p.endswith("CAMERA")) for p in perms],
        **kw,  # type: ignore[arg-type]
    )


def _finding(rule: str, file: str, line: int, evidence: str, sev: Severity = Severity.MEDIUM, **kw: object) -> Finding:
    return Finding(
        rule_id=rule,
        title=f"title {rule}",
        severity=sev,
        category=FindingCategory.CRYPTO,
        description="d",
        file=file,
        line=line,
        evidence=evidence,
        **kw,  # type: ignore[arg-type]
    )


def _report(job: str, pkg: AppPackage, findings: list[Finding]) -> AnalysisReport:
    return AnalysisReport(job_id=job, package=pkg, findings=findings)


def _activity(name: str, exported: bool, links: tuple[str, ...] = (), permission: str | None = None) -> Component:
    filters = [IntentFilter(actions=(VIEW,), categories=(BROWSABLE,), schemes=links)] if links else []
    return Component(
        name=name,
        type=ComponentType.ACTIVITY,
        exported=exported,
        exported_explicit=True,
        permission=permission,
        intent_filters=filters,
    )


def _pair() -> tuple[AnalysisReport, AnalysisReport]:
    old = _pkg(
        "1.0",
        "10",
        [
            _activity("com.example.app.Main", True),
            _activity("com.example.app.Settings", False),
            _activity("com.example.app.Legacy", True),
        ],
        ["android.permission.INTERNET"],
        allow_backup=False,
    )
    new = _pkg(
        "1.1",
        "11",
        [
            _activity("com.example.app.Main", True, links=("myapp",)),
            _activity("com.example.app.Settings", True),
            _activity("com.example.app.Share", True),
        ],
        ["android.permission.INTERNET", "android.permission.CAMERA"],
        allow_backup=True,
        debuggable=True,
    )
    base = _report(
        "a",
        old,
        [
            # Same code at another line: unchanged.
            _finding("R-HASH", "Crypto.java", 10, 'MessageDigest.getInstance("MD5")'),
            # Class moved to another file: unchanged.
            _finding("R-ECB", "old/Cipher.java", 5, 'Cipher.getInstance("AES/ECB")'),
            # Gone: fixed.
            _finding("R-LOG", "Auth.java", 40, "Log.d(TAG, token)", Severity.LOW),
            # Two findings of one rule in one file, one edited, one removed.
            _finding("R-WEAK", "Hash.java", 20, 'getInstance("MD5").digest(a); i < n'),
            _finding("R-WEAK", "Hash.java", 50, 'toBubble(getInstance("SHA-1").digest(k2))'),
            _finding("AI-1", "Main.java", 3, "x", source=FindingSource.LLM),
        ],
    )
    head = _report(
        "b",
        new,
        [
            _finding("R-HASH", "Crypto.java", 31, 'MessageDigest.getInstance(  "MD5")'),
            _finding("R-ECB", "new/Cipher.java", 7, 'Cipher.getInstance("AES/ECB")'),
            _finding("R-WEAK", "Hash.java", 18, 'byte[] d = getInstance("MD5").digest(a);'),
            _finding("R-SQL", "Db.java", 9, "rawQuery(q + id)", Severity.HIGH),
            _finding("AI-2", "Main.java", 4, "y", source=FindingSource.LLM),
        ],
    )
    return base, head


def test_findings_are_matched_without_line_numbers() -> None:
    base, head = _pair()
    d = diff_reports(base, head)
    assert [f.rule_id for f in d.new_findings] == ["R-SQL"]
    fixed = {(f.rule_id, f.line) for f in d.fixed_findings}
    # The edited MD5 line pairs with the MD5 finding, so the SHA-1 one is the fixed one.
    assert fixed == {("R-LOG", 40), ("R-WEAK", 50)}
    assert d.unchanged_findings == 3
    assert d.ai_findings_ignored == 2
    assert d.findings[0].change is Change.ADDED  # new first, then fixed


def test_manifest_changes() -> None:
    base, head = _pair()
    d = diff_reports(base, head)
    assert d.same_package and not d.downgrade
    assert d.base.label == "1.0" and d.head.label == "1.1"

    settings = {s.field: s for s in d.settings}
    assert settings["debuggable"].worse and settings["debuggable"].after == "true"
    assert settings["allowBackup"].worse and (settings["allowBackup"].before, settings["allowBackup"].after) == (
        "false",
        "true",
    )

    comps = {c.name.rsplit(".", 1)[-1]: c for c in d.components}
    assert comps["Share"].change is Change.ADDED and comps["Share"].worse
    assert comps["Legacy"].change is Change.REMOVED and not comps["Legacy"].worse
    assert comps["Main"].reachable and comps["Share"].reachable
    assert comps["Settings"].change is Change.CHANGED and comps["Settings"].worse
    assert "exported: false → true" in comps["Settings"].details
    assert comps["Main"].worse and "deep link added: myapp://" in comps["Main"].details
    # What another app can now reach comes first.
    assert all(c.worse for c in d.components[:3]) and not d.components[-1].worse

    perms = {p.name: p for p in d.permissions}
    assert perms["android.permission.CAMERA"].change is Change.ADDED and perms["android.permission.CAMERA"].dangerous
    assert d.deep_links_added == ["myapp://"]
    assert d.risk_delta == head.risk_score - base.risk_score
    assert not d.empty


def test_guarded_component_is_not_worse_and_downgrade_is_flagged() -> None:
    signature = Permission(name="com.example.app.PRIVATE", protection_level="signature", declared=True)
    old = _pkg("2.0", "20", [], [], declared_permissions=[signature])
    new = _pkg(
        "1.9",
        "19",
        [_activity("com.example.app.Internal", True, permission="com.example.app.PRIVATE")],
        [],
        declared_permissions=[signature],
    )
    d = diff_reports(_report("a", old, []), _report("b", new, []))
    assert d.downgrade
    assert d.components[0].change is Change.ADDED and not d.components[0].worse
    assert d.components[0].exported_after and not d.components[0].reachable


def test_same_report_is_empty() -> None:
    base, _ = _pair()
    d = diff_reports(base, base)
    assert d.empty and d.unchanged_findings == 5 and not d.findings


def test_cli_diff_from_json_reports(tmp_path: Path) -> None:
    from cli.main import app

    base, head = _pair()
    a, b, out = tmp_path / "a.json", tmp_path / "b.json", tmp_path / "diff.json"
    a.write_text(base.model_dump_json())
    b.write_text(head.model_dump_json())
    runner = CliRunner()
    result = runner.invoke(app, ["diff", str(a), str(b), "--json", str(out), "--fail-on-new", "high"])
    assert result.exit_code == 2, result.output
    assert "Version diff" in result.output and "R-SQL" in result.output and "FIXED" in result.output
    assert '"risk_delta"' in out.read_text()
    ok = runner.invoke(app, ["diff", str(a), str(b), "--fail-on-new", "critical"])
    assert ok.exit_code == 0, ok.output
    bad = tmp_path / "bad.json"
    bad.write_text("{}")
    assert runner.invoke(app, ["diff", str(bad), str(b)]).exit_code == 1


def test_api_diff(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from api.main import create_app
    from d3x_core.config import Settings
    from d3x_core.services.job_manager import JobManager

    base, head = _pair()
    reports = {"a": base, "b": head}
    monkeypatch.setattr(JobManager, "report", lambda _self, job_id: reports.get(job_id))
    settings = Settings(
        home=tmp_path,
        workspace=tmp_path / "ws",
        jadx_bin=None,
        apktool_bin=None,
        jadx_threads=1,
        extract_timeout_s=60,
        max_upload_mb=1,
        max_unpacked_mb=10,
        api_token="t",
        cors_origins=(),
    )
    with TestClient(create_app(settings)) as c:
        auth = {"Authorization": "Bearer t"}
        r = c.get("/api/v1/jobs/b/diff/a", headers=auth)
        assert r.status_code == 200, r.text
        body = r.json()
        assert body["base"]["version_name"] == "1.0" and body["head"]["version_name"] == "1.1"
        assert [x["finding"]["rule_id"] for x in body["findings"] if x["change"] == "added"] == ["R-SQL"]
        assert c.get("/api/v1/jobs/b/diff/b", headers=auth).status_code == 400
        assert c.get("/api/v1/jobs/b/diff/missing", headers=auth).status_code == 409
