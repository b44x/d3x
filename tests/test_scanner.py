from __future__ import annotations

from pathlib import Path

from d3x_core.domain.entities import AppPackage, Severity
from d3x_core.services.attack_surface import build_attack_surface
from d3x_core.services.security_scanner import scan_manifest, scan_sources, sort_findings


def _rules(findings) -> dict[str, list]:
    out: dict[str, list] = {}
    for f in findings:
        out.setdefault(f.rule_id, []).append(f)
    return out


def test_manifest_rules(package: AppPackage) -> None:
    rules = _rules(scan_manifest(package))
    assert "D3X-MAN-001" in rules  # debuggable
    assert "D3X-MAN-003" in rules  # cleartext
    exported = {f.component for f in rules["D3X-MAN-004"]}
    assert "com.example.vuln.SyncService" in exported  # guarded only by a normal-level permission
    assert "com.example.vuln.PushReceiver" in exported
    assert "com.example.vuln.DataProvider" in exported
    assert "com.example.vuln.SafeService" not in exported  # signature permission
    assert "com.example.vuln.BootReceiver" not in exported  # system-only broadcast
    assert "com.example.vuln.MainActivity" not in exported  # launcher
    assert {f.severity for f in rules["D3X-MAN-005"]} == {Severity.HIGH}
    assert any("vulnapp" in f.title for f in rules["D3X-MAN-007"])
    assert "D3X-MAN-006" in rules  # weak custom permission
    assert "D3X-MAN-010" in rules  # singleTask + targetSdk 29
    assert any("READ_SMS" in f.title for f in rules["D3X-MAN-011"])


def test_source_rules_skip_libraries(sources_dir: Path) -> None:
    findings, stats = scan_sources(sorted(sources_dir.rglob("*.java")), sources_dir)
    rules = _rules(findings)
    assert {"D3X-SRC-001", "D3X-SRC-004", "D3X-SRC-005", "D3X-SRC-011", "D3X-SRC-013"} <= rules.keys()
    assert "D3X-SRC-015" not in rules  # androidx/ excluded by default
    assert stats.files_skipped == 1
    trust = rules["D3X-SRC-005"][0]
    assert trust.file == "com/example/vuln/NetUtil.java"
    assert trust.line == 8

    with_libs, _ = scan_sources(sorted(sources_dir.rglob("*.java")), sources_dir, include_libraries=True)
    assert "D3X-SRC-015" in _rules(with_libs)


def test_sorting_and_dedupe(package: AppPackage) -> None:
    findings = scan_manifest(package)
    ordered = sort_findings(findings + findings)
    assert len(ordered) == len({f.id for f in findings})
    ranks = [f.severity.rank for f in ordered]
    assert ranks == sorted(ranks, reverse=True)


def test_attack_surface_graph(package: AppPackage) -> None:
    findings = sort_findings(scan_manifest(package))
    graph = build_attack_surface(package, findings)
    ids = {n.id for n in graph.nodes}
    assert {"app", "actor:apps", "actor:browser"} <= ids
    labels = {n.label for n in graph.nodes}
    assert "vulnapp://open" in labels
    assert "content://com.example.vuln.data" in labels
    assert "FileProvider" not in labels  # not exported
    for e in graph.edges:
        assert e.source in ids and e.target in ids
    assert any(e.dangerous for e in graph.edges)


# -- regressions from real-world APKs ----------------------------------------------------


def _scan_snippet(tmp_path: Path, code: str, rel: str = "com/example/app/X.java"):
    path = tmp_path / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(code)
    findings, _ = scan_sources([path], tmp_path)
    return _rules(findings)


def test_pem_header_parsers_are_not_secrets(tmp_path: Path) -> None:
    code = """
    class PEMDecoder {
        boolean rsa(String s) { return s.startsWith("-----BEGIN RSA PRIVATE KEY-----"); }
        void enc(StringBuilder sb) { sb.append("-----BEGIN OPENSSH PRIVATE KEY-----\\n"); }
    }"""
    assert "D3X-SRC-003" not in _scan_snippet(tmp_path, code)


def test_embedded_private_key_still_detected(tmp_path: Path) -> None:
    body = "MIIEowIBAAKCAQEAu1SU1LfVLPHCozMxH2Mo4lgOEePzNm0tRgeLezV6ffAt0gunVTLw7onLRnrq0"
    escaped = f'String K = "-----BEGIN RSA PRIVATE KEY-----\\n{body}\\n-----END RSA PRIVATE KEY-----";'
    concat = f'String K = "-----BEGIN PRIVATE KEY-----" +\n    "{body}";'
    assert "D3X-SRC-003" in _scan_snippet(tmp_path, escaped, "a/A.java")
    assert "D3X-SRC-003" in _scan_snippet(tmp_path, concat, "b/B.java")


def test_no_arg_check_server_trusted_ignored(tmp_path: Path) -> None:
    code = "class Spake2 { public void checkServerTrusted() {\n} }"
    assert "D3X-SRC-005" not in _scan_snippet(tmp_path, code)


def test_system_only_permission_guards_component(package: AppPackage) -> None:
    receiver = next(c for c in package.components if c.name.endswith("PushReceiver"))
    guarded = receiver.model_copy(update={"permission": "android.permission.DUMP"})
    pkg = package.model_copy(update={"components": [guarded]})
    assert not [f for f in scan_manifest(pkg) if f.rule_id == "D3X-MAN-004"]


def test_attack_graph_collapses_entry_explosion(package: AppPackage) -> None:
    from d3x_core.domain.entities import IntentFilter
    from d3x_core.services.attack_surface import MAX_ENTRIES_PER_COMPONENT

    deep = next(c for c in package.components if c.name.endswith("DeepLinkActivity"))
    many = IntentFilter(
        actions=("android.intent.action.VIEW",),
        categories=("android.intent.category.BROWSABLE",),
        schemes=tuple(f"s{i}" for i in range(12)),
        hosts=("*",),
        paths=tuple(f"/.*\\\\.ext{i}" for i in range(8)),
    )
    noisy = deep.model_copy(update={"intent_filters": [*deep.intent_filters, many]})
    pkg = package.model_copy(update={"components": [noisy]})
    graph = build_attack_surface(pkg, [])
    entries = [n for n in graph.nodes if n.kind.value == "entry"]
    assert len(entries) == MAX_ENTRIES_PER_COMPONENT
    more = next(n for n in entries if n.data["entry"] == "more")
    assert more.label.startswith("+") and len(more.data["detail"]) > 1
    assert not any(".ext" in n.label for n in entries)  # path patterns never become nodes


def test_mutable_pending_intent_as_jadx_writes_it(tmp_path: Path) -> None:
    # JADX inlines PendingIntent flags: FLAG_MUTABLE is 33554432, FLAG_IMMUTABLE 67108864.
    mutable = "PendingIntent.getService(this, 0, new Intent(this, (Class<?>) S.class), 33554432);"
    mutable_update = "PendingIntent.getActivity(ctx, 0, i, 167772160);"
    named = "PendingIntent.getBroadcast(ctx, 0, i, PendingIntent.FLAG_MUTABLE);"
    immutable = "PendingIntent.getActivity(ctx, 0, i, 201326592);"
    assert "D3X-SRC-019" in _scan_snippet(tmp_path, mutable, "a/A.java")
    assert "D3X-SRC-019" in _scan_snippet(tmp_path, mutable_update, "b/B.java")
    assert "D3X-SRC-019" in _scan_snippet(tmp_path, named, "c/C.java")
    assert "D3X-SRC-019" not in _scan_snippet(tmp_path, immutable, "d/D.java")
