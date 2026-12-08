"""Parse a *decoded* (text) AndroidManifest.xml into the AppPackage domain entity.

Untrusted XML is parsed with defusedxml to block entity-expansion / XXE payloads.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from xml.etree.ElementTree import Element

from defusedxml import ElementTree as SafeET
from defusedxml.common import DefusedXmlException

from d3x_core.domain.entities import AppPackage, Component, ComponentType, IntentFilter, Permission
from d3x_core.domain.errors import ExtractionError

ANDROID_NS = "http://schemas.android.com/apk/res/android"
_A = f"{{{ANDROID_NS}}}"

DANGEROUS_PERMISSIONS: frozenset[str] = frozenset(
    f"android.permission.{p}"
    for p in [
        "READ_CALENDAR",
        "WRITE_CALENDAR",
        "CAMERA",
        "READ_CONTACTS",
        "WRITE_CONTACTS",
        "GET_ACCOUNTS",
        "ACCESS_FINE_LOCATION",
        "ACCESS_COARSE_LOCATION",
        "ACCESS_BACKGROUND_LOCATION",
        "RECORD_AUDIO",
        "READ_PHONE_STATE",
        "READ_PHONE_NUMBERS",
        "CALL_PHONE",
        "ANSWER_PHONE_CALLS",
        "READ_CALL_LOG",
        "WRITE_CALL_LOG",
        "ADD_VOICEMAIL",
        "USE_SIP",
        "PROCESS_OUTGOING_CALLS",
        "BODY_SENSORS",
        "BODY_SENSORS_BACKGROUND",
        "SEND_SMS",
        "RECEIVE_SMS",
        "READ_SMS",
        "RECEIVE_WAP_PUSH",
        "RECEIVE_MMS",
        "READ_EXTERNAL_STORAGE",
        "WRITE_EXTERNAL_STORAGE",
        "ACCESS_MEDIA_LOCATION",
        "ACTIVITY_RECOGNITION",
        "READ_MEDIA_IMAGES",
        "READ_MEDIA_VIDEO",
        "READ_MEDIA_AUDIO",
        "POST_NOTIFICATIONS",
        "NEARBY_WIFI_DEVICES",
        "BLUETOOTH_SCAN",
        "BLUETOOTH_CONNECT",
        "BLUETOOTH_ADVERTISE",
        "UWB_RANGING",
    ]
)

_TAG_TYPES: dict[str, ComponentType] = {
    "activity": ComponentType.ACTIVITY,
    "activity-alias": ComponentType.ACTIVITY_ALIAS,
    "service": ComponentType.SERVICE,
    "receiver": ComponentType.RECEIVER,
    "provider": ComponentType.PROVIDER,
}


@dataclass(slots=True)
class SdkInfo:
    min_sdk: int | None = None
    target_sdk: int | None = None
    version_code: str | None = None
    version_name: str | None = None


def _attr(el: Element, name: str) -> str | None:
    value = el.get(_A + name)
    if value is None:
        value = el.get(f"android:{name}")
    return value.strip() if isinstance(value, str) else None


def _bool(value: str | None) -> bool | None:
    if value is None:
        return None
    lowered = value.lower()
    if lowered in {"true", "1"}:
        return True
    if lowered in {"false", "0"}:
        return False
    return None  # unresolved resource reference such as @bool/x


def _int(value: str | None) -> int | None:
    if value is None:
        return None
    try:
        return int(value, 0) if value.lower().startswith("0x") else int(value)
    except ValueError:
        return None


def _qualify(name: str, package: str) -> str:
    if name.startswith("."):
        return package + name
    if "." not in name:
        return f"{package}.{name}"
    return name


def parse_apktool_yml(path: Path) -> SdkInfo:
    """Extract sdk/version info from apktool.yml without a YAML dependency."""
    if not path.is_file():
        return SdkInfo()
    text = path.read_text(encoding="utf-8", errors="replace")

    def grab(key: str) -> str | None:
        m = re.search(rf"^\s*{key}:\s*'?\"?([^'\"\n]+)", text, re.MULTILINE)
        return m.group(1).strip() if m else None

    return SdkInfo(
        min_sdk=_int(grab("minSdkVersion")),
        target_sdk=_int(grab("targetSdkVersion")),
        version_code=grab("versionCode"),
        version_name=grab("versionName"),
    )


def _parse_intent_filter(el: Element) -> IntentFilter:
    actions = tuple(a for a in (_attr(x, "name") for x in el.findall("action")) if a)
    categories = tuple(c for c in (_attr(x, "name") for x in el.findall("category")) if c)
    schemes: list[str] = []
    hosts: list[str] = []
    paths: list[str] = []
    mimes: list[str] = []
    for data in el.findall("data"):
        if s := _attr(data, "scheme"):
            schemes.append(s)
        if h := _attr(data, "host"):
            port = _attr(data, "port")
            hosts.append(f"{h}:{port}" if port else h)
        for key in ("path", "pathPrefix", "pathPattern", "pathAdvancedPattern", "pathSuffix"):
            if p := _attr(data, key):
                paths.append(p if p.startswith(("/", ".")) else "/" + p)
        if m := _attr(data, "mimeType"):
            mimes.append(m)
    return IntentFilter(
        actions=actions,
        categories=categories,
        schemes=tuple(dict.fromkeys(schemes)),
        hosts=tuple(dict.fromkeys(hosts)),
        paths=tuple(dict.fromkeys(paths)),
        mime_types=tuple(dict.fromkeys(mimes)),
        auto_verify=_bool(_attr(el, "autoVerify")) is True,
        priority=_int(_attr(el, "priority")),
    )


def _resolve_exported(
    el: Element, ctype: ComponentType, filters: list[IntentFilter], target_sdk: int | None
) -> tuple[bool, bool]:
    explicit = _bool(_attr(el, "exported"))
    if explicit is not None:
        return explicit, True
    if ctype is ComponentType.PROVIDER:
        # Providers were exported by default for targetSdk <= 16.
        return (target_sdk is not None and target_sdk <= 16), False
    return bool(filters), False


def parse_manifest(
    manifest_xml: str,
    *,
    file_name: str,
    sha256: str,
    size_bytes: int,
    sdk_override: SdkInfo | None = None,
) -> AppPackage:
    try:
        root = SafeET.fromstring(manifest_xml.encode("utf-8"))
    except (SafeET.ParseError, DefusedXmlException) as exc:
        raise ExtractionError("Failed to parse decoded AndroidManifest.xml", detail=str(exc)) from exc

    if root.tag != "manifest":
        raise ExtractionError(f"Unexpected manifest root element <{root.tag}>")

    package = root.get("package") or ""
    sdk = sdk_override or SdkInfo()
    uses_sdk = root.find("uses-sdk")
    min_sdk = _int(_attr(uses_sdk, "minSdkVersion")) if uses_sdk is not None else None
    target_sdk = _int(_attr(uses_sdk, "targetSdkVersion")) if uses_sdk is not None else None
    min_sdk = min_sdk if min_sdk is not None else sdk.min_sdk
    target_sdk = target_sdk if target_sdk is not None else (sdk.target_sdk or min_sdk)

    declared = [
        Permission(
            name=_attr(p, "name") or "",
            protection_level=(_attr(p, "protectionLevel") or "normal"),
            declared=True,
        )
        for p in root.findall("permission")
        if _attr(p, "name")
    ]

    uses: dict[str, Permission] = {}
    for tag in ("uses-permission", "uses-permission-sdk-23", "uses-permission-sdk-m"):
        for p in root.findall(tag):
            name = _attr(p, "name")
            if name and name not in uses:
                uses[name] = Permission(
                    name=name,
                    dangerous=name in DANGEROUS_PERMISSIONS,
                    max_sdk=_int(_attr(p, "maxSdkVersion")),
                )

    app = root.find("application")
    components: list[Component] = []
    if app is not None:
        app_permission = _attr(app, "permission")
        for child in app:
            ctype = _TAG_TYPES.get(child.tag)
            name = _attr(child, "name")
            if ctype is None or not name:
                continue
            filters = [_parse_intent_filter(f) for f in child.findall("intent-filter")]
            exported, explicit = _resolve_exported(child, ctype, filters, target_sdk)
            authorities = _attr(child, "authorities")
            components.append(
                Component(
                    name=_qualify(name, package),
                    type=ctype,
                    exported=exported,
                    exported_explicit=explicit,
                    enabled=_bool(_attr(child, "enabled")) is not False,
                    permission=_attr(child, "permission") or app_permission,
                    read_permission=_attr(child, "readPermission"),
                    write_permission=_attr(child, "writePermission"),
                    authorities=tuple(a for a in (authorities or "").split(";") if a),
                    grant_uri_permissions=_bool(_attr(child, "grantUriPermissions")) is True,
                    task_affinity=_attr(child, "taskAffinity"),
                    launch_mode=_attr(child, "launchMode"),
                    target_activity=(_qualify(t, package) if (t := _attr(child, "targetActivity")) else None),
                    process=_attr(child, "process"),
                    intent_filters=filters,
                )
            )

    def app_attr(name: str) -> str | None:
        return _attr(app, name) if app is not None else None

    allow_backup = _bool(app_attr("allowBackup"))
    if app is not None and app_attr("allowBackup") is None:
        allow_backup = True  # platform default

    return AppPackage(
        package_name=package,
        file_name=file_name,
        sha256=sha256,
        size_bytes=size_bytes,
        version_name=_attr(root, "versionName") or sdk.version_name,
        version_code=_attr(root, "versionCode") or sdk.version_code,
        min_sdk=min_sdk,
        target_sdk=target_sdk,
        compile_sdk=_int(_attr(root, "compileSdkVersion") or root.get("platformBuildVersionCode")),
        debuggable=_bool(app_attr("debuggable")) is True,
        allow_backup=allow_backup,
        uses_cleartext_traffic=_bool(app_attr("usesCleartextTraffic")),
        network_security_config=app_attr("networkSecurityConfig"),
        test_only=_bool(app_attr("testOnly")) is True,
        application_class=_qualify(n, package) if (n := app_attr("name")) else None,
        components=components,
        uses_permissions=sorted(uses.values(), key=lambda p: p.name),
        declared_permissions=declared,
        manifest_xml=manifest_xml,
    )
