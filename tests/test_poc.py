from __future__ import annotations

import shlex
from pathlib import Path

from d3x_core.domain.entities import AppPackage
from d3x_core.services.poc_generator import _concrete_path, build_pocs, poc_script

SOURCES = Path(__file__).parent / "fixtures" / "sources"


def _device_args(command: str) -> list[str]:
    """What the device shell receives: strip the host quoting, then split like the device does."""
    host = shlex.split(command)
    assert host[:2] == ["adb", "shell"]
    return shlex.split(" ".join(host[2:])) if len(host) > 3 else shlex.split(host[2])


def test_pocs_use_extras_and_query_params_from_code(package: AppPackage) -> None:
    pocs = {p.component.rsplit(".", 1)[-1]: p for p in build_pocs(package, SOURCES)}
    deep = pocs["DeepLinkActivity"]
    extras = {e.key: e for e in deep.extras}
    assert extras["redirect_url"].value == "https://attacker.example/d3x"
    assert extras["EXIT"].value is None  # teardown flag: listed, never sent
    assert extras["next_intent"].type == "parcelable"
    assert extras["token"].type == "query"

    direct = _device_args(deep.commands[0].command)
    assert direct[:4] == ["am", "start", "-n", "com.example.vuln/com.example.vuln.DeepLinkActivity"]
    assert "--es" in direct and "redirect_url" in direct and "EXIT" not in direct

    links = [_device_args(c.command) for c in deep.commands if c.label.startswith("Deep link")]
    uris = [args[args.index("-d") + 1] for args in links]
    assert "vulnapp://open?token=d3x" in uris
    assert "https://vuln.example.com/pay?token=d3x" in uris
    assert all("--es" not in args for args in links)  # a browser cannot send extras
    assert any("intent redirection" in n for n in deep.notes)
    assert 'putExtra("redirect_url", "https://attacker.example/d3x")' in deep.kotlin


def test_provider_poc_queries_uri_matcher_paths(package: AppPackage) -> None:
    [provider] = [p for p in build_pocs(package, SOURCES) if p.type.value == "provider"]
    uris = [_device_args(c.command)[-1] for c in provider.commands]
    assert uris[:3] == [
        "content://com.example.vuln.data/",
        "content://com.example.vuln.data/users",
        "content://com.example.vuln.data/users/1",
    ]
    assert any("..%2F" in u for u in uris)  # grantUriPermissions: traversal probe


def test_guarded_components_sorted_last_and_script(package: AppPackage) -> None:
    pocs = build_pocs(package, SOURCES)
    guarded = [p.guarded for p in pocs]
    assert guarded == sorted(guarded) and any(guarded)
    script = poc_script(package, pocs)
    assert script.startswith("#!/usr/bin/env bash") and script.count("adb shell") >= len(pocs)


def test_concrete_path_from_patterns() -> None:
    assert _concrete_path("/pks/lookup.*") == "/pks/lookup"
    assert _concrete_path("/.*\\\\.eap-config") == "/d3x.eap-config"
    assert _concrete_path("/pay") == "/pay"


def test_script_survives_hostile_manifest_strings(package: AppPackage, tmp_path: Path) -> None:
    import subprocess

    evil = "com.example.vuln.X\ntouch PWNED #'\"$(id)`id`"
    comp = package.components[0].model_copy(update={"name": evil, "exported": True, "permission": None})
    pkg = package.model_copy(update={"components": [comp]})
    script = poc_script(pkg, build_pocs(pkg, None))
    # Every non-blank line is a comment or an adb command: nothing else would run.
    assert all(line.startswith(("#", "adb shell ", "set -u")) for line in script.splitlines() if line.strip())
    # The shell parses it and runs only `adb`, which we stub to record its device argument.
    (tmp_path / "adb").write_text('#!/bin/sh\nprintf "%s\\n" "$2" >> calls.txt\n')
    (tmp_path / "adb").chmod(0o755)
    env = {"PATH": f"{tmp_path}:/usr/bin:/bin"}
    subprocess.run(["bash", "-c", script], cwd=tmp_path, env=env, check=True)
    assert not (tmp_path / "PWNED").exists()
    calls = (tmp_path / "calls.txt").read_text()
    assert "touch PWNED" in calls  # the hostile name reached adb as data, quoted
