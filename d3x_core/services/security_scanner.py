"""Deterministic static analysis: manifest misconfigurations + source-code pattern rules."""

from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from pathlib import Path

from d3x_core.domain.entities import (
    AppPackage,
    Component,
    ComponentType,
    Finding,
    FindingCategory,
    Severity,
)

# --------------------------------------------------------------------------------------
# Manifest rules
# --------------------------------------------------------------------------------------

_STRONG_LEVELS = ("signature", "signatureorsystem", "knownsigner", "internal")

SENSITIVE_PERMISSIONS: dict[str, tuple[Severity, str]] = {
    "android.permission.SYSTEM_ALERT_WINDOW": (Severity.MEDIUM, "overlay attacks / tapjacking"),
    "android.permission.REQUEST_INSTALL_PACKAGES": (Severity.MEDIUM, "side-loading of further APKs"),
    "android.permission.QUERY_ALL_PACKAGES": (Severity.LOW, "full installed-app inventory (privacy)"),
    "android.permission.MANAGE_EXTERNAL_STORAGE": (Severity.MEDIUM, "unrestricted shared storage access"),
    "android.permission.READ_SMS": (Severity.MEDIUM, "OTP / 2FA code interception"),
    "android.permission.RECEIVE_SMS": (Severity.MEDIUM, "OTP / 2FA code interception"),
    "android.permission.SEND_SMS": (Severity.MEDIUM, "premium SMS fraud"),
    "android.permission.READ_CALL_LOG": (Severity.LOW, "call history exfiltration"),
    "android.permission.BIND_ACCESSIBILITY_SERVICE": (Severity.HIGH, "full UI control (banking-trojan vector)"),
    "android.permission.BIND_DEVICE_ADMIN": (Severity.HIGH, "device administration"),
    "android.permission.READ_PRIVILEGED_PHONE_STATE": (Severity.MEDIUM, "device identifiers"),
}


def is_strong_permission(name: str | None, package: AppPackage) -> bool:
    """True if the permission meaningfully restricts third-party callers."""
    if not name:
        return False
    declared = package.declared_permission(name)
    if declared is not None:
        level = (declared.protection_level or "normal").lower()
        return any(s in level for s in _STRONG_LEVELS)
    # Platform permissions guarding BIND_* / system-only actions are signature|privileged.
    return name.startswith("android.permission.BIND_") or name in SYSTEM_ONLY_PERMISSIONS


# Platform permissions that third-party apps cannot obtain (signature / privileged / development).
SYSTEM_ONLY_PERMISSIONS: frozenset[str] = frozenset(
    {
        "android.permission.BROADCAST_SMS",
        "android.permission.BROADCAST_WAP_PUSH",
        "android.permission.BROADCAST_PACKAGE_REMOVED",
        "android.permission.DUMP",
        "android.permission.INSTALL_PACKAGES",
        "android.permission.DELETE_PACKAGES",
        "android.permission.PACKAGE_USAGE_STATS",
        "android.permission.WRITE_SECURE_SETTINGS",
        "android.permission.MANAGE_DOCUMENTS",
        "android.permission.STATUS_BAR_SERVICE",
        "android.permission.SEND_RESPOND_VIA_MESSAGE",
        "android.permission.CALL_PRIVILEGED",
        "android.permission.START_VIEW_PERMISSION_USAGE",
        "android.permission.MODIFY_PHONE_STATE",
        "com.google.android.c2dm.permission.SEND",
        "com.google.android.gms.auth.api.phone.permission.SEND",
    }
)


_COMPONENT_SEVERITY = {
    ComponentType.ACTIVITY: Severity.LOW,
    ComponentType.ACTIVITY_ALIAS: Severity.LOW,
    ComponentType.RECEIVER: Severity.MEDIUM,
    ComponentType.SERVICE: Severity.MEDIUM,
    ComponentType.PROVIDER: Severity.HIGH,
}

_COMPONENT_RISK = {
    ComponentType.ACTIVITY: "Any app can start it with crafted extras, potentially bypassing auth flows or "
    "reaching internal screens.",
    ComponentType.ACTIVITY_ALIAS: "Any app can start the aliased activity with crafted extras.",
    ComponentType.RECEIVER: "Any app can send it broadcasts with attacker-controlled extras.",
    ComponentType.SERVICE: "Any app can bind/start it and invoke its IPC surface.",
    ComponentType.PROVIDER: "Any app can query/modify its data, risking SQL injection and path traversal.",
}


def _is_system_only_receiver(component: Component) -> bool:
    protected = {
        "android.intent.action.BOOT_COMPLETED",
        "android.intent.action.LOCKED_BOOT_COMPLETED",
        "android.intent.action.MY_PACKAGE_REPLACED",
        "android.intent.action.PACKAGE_ADDED",
        "android.intent.action.TIMEZONE_CHANGED",
        "android.intent.action.TIME_SET",
        "android.intent.action.LOCALE_CHANGED",
    }
    actions = set(component.actions)
    return bool(actions) and actions <= protected


def scan_manifest(package: AppPackage) -> list[Finding]:
    findings: list[Finding] = []
    add = findings.append
    target = package.target_sdk

    if package.debuggable:
        add(
            Finding(
                rule_id="D3X-MAN-001",
                title="Application is debuggable",
                severity=Severity.HIGH,
                category=FindingCategory.MANIFEST,
                description='android:debuggable="true" lets anyone with ADB attach a debugger (JDWP), dump memory '
                "and execute code inside the app process.",
                recommendation="Remove android:debuggable from release builds; rely on the build type to set it.",
                evidence='android:debuggable="true"',
                cwe="CWE-489",
                masvs="MASVS-RESILIENCE-4",
            )
        )

    if package.allow_backup:
        add(
            Finding(
                rule_id="D3X-MAN-002",
                title="Application data can be backed up",
                severity=Severity.MEDIUM if target is None or target < 31 else Severity.LOW,
                category=FindingCategory.STORAGE,
                description="allowBackup is enabled (explicitly or by default). Private app data, tokens and databases "
                "can be extracted via 'adb backup' or cloud/device-transfer backups.",
                recommendation='Set android:allowBackup="false" or define dataExtractionRules/fullBackupContent that '
                "exclude sensitive files.",
                evidence='android:allowBackup="true"',
                cwe="CWE-530",
                masvs="MASVS-STORAGE-2",
            )
        )

    if package.uses_cleartext_traffic:
        add(
            Finding(
                rule_id="D3X-MAN-003",
                title="Cleartext HTTP traffic permitted",
                severity=Severity.MEDIUM,
                category=FindingCategory.NETWORK,
                description='usesCleartextTraffic="true" allows unencrypted HTTP, exposing traffic to MITM.',
                recommendation="Disable cleartext traffic and use a network security config with domain-scoped "
                "exceptions only where unavoidable.",
                evidence='android:usesCleartextTraffic="true"',
                cwe="CWE-319",
                masvs="MASVS-NETWORK-1",
            )
        )
    elif package.uses_cleartext_traffic is None and not package.network_security_config and target and target < 28:
        add(
            Finding(
                rule_id="D3X-MAN-003",
                title="Cleartext HTTP traffic permitted by default",
                severity=Severity.LOW,
                category=FindingCategory.NETWORK,
                description=f"targetSdk {target} < 28 and no network security config: cleartext traffic is allowed "
                "by default and user-installed CAs are trusted.",
                recommendation="Target API 28+ or add a network security config that disables cleartext.",
                cwe="CWE-319",
                masvs="MASVS-NETWORK-1",
            )
        )

    if package.test_only:
        add(
            Finding(
                rule_id="D3X-MAN-008",
                title="testOnly build",
                severity=Severity.MEDIUM,
                category=FindingCategory.MANIFEST,
                description='android:testOnly="true" marks a development build; it may expose debug functionality.',
                recommendation="Never ship testOnly builds.",
                cwe="CWE-489",
            )
        )

    if package.min_sdk is not None and package.min_sdk < 23:
        add(
            Finding(
                rule_id="D3X-MAN-009",
                title=f"Supports outdated Android versions (minSdk {package.min_sdk})",
                severity=Severity.LOW,
                category=FindingCategory.MANIFEST,
                description="Devices below API 23 lack runtime permissions and many platform security fixes.",
                recommendation="Raise minSdkVersion to at least 23 (preferably 26+).",
                masvs="MASVS-CODE-3",
            )
        )

    for component in package.components:
        if not (component.exported and component.enabled):
            continue
        findings.extend(_component_findings(component, package))

    weak_custom = [
        p
        for p in package.declared_permissions
        if not any(s in (p.protection_level or "normal").lower() for s in _STRONG_LEVELS)
    ]
    for perm in weak_custom:
        guarded = [
            c.short_name
            for c in package.exported_components
            if perm.name in (c.permission, c.read_permission, c.write_permission)
        ]
        if guarded:
            add(
                Finding(
                    rule_id="D3X-MAN-006",
                    title=f"Weak custom permission '{perm.name.rsplit('.', 1)[-1]}'",
                    severity=Severity.MEDIUM,
                    category=FindingCategory.PERMISSIONS,
                    description=f"Custom permission {perm.name} uses protectionLevel '{perm.protection_level}', so any "
                    f"app can request it and reach: {', '.join(guarded)}.",
                    recommendation='Use protectionLevel="signature" for permissions guarding internal components.',
                    evidence=f'protectionLevel="{perm.protection_level}"',
                    cwe="CWE-732",
                    masvs="MASVS-PLATFORM-1",
                )
            )

    for perm in package.uses_permissions:
        if perm.name in SENSITIVE_PERMISSIONS:
            sev, why = SENSITIVE_PERMISSIONS[perm.name]
            add(
                Finding(
                    rule_id="D3X-MAN-011",
                    title=f"Sensitive permission: {perm.name.rsplit('.', 1)[-1]}",
                    severity=sev,
                    category=FindingCategory.PERMISSIONS,
                    description=f"The app requests {perm.name}, enabling {why}. Verify it is strictly required.",
                    recommendation="Remove the permission or justify it; scope features behind runtime checks.",
                    evidence=perm.name,
                    masvs="MASVS-PRIVACY-1",
                )
            )

    for component in package.components:
        if (
            component.type is ComponentType.SERVICE
            and component.permission == "android.permission.BIND_ACCESSIBILITY_SERVICE"
        ):
            add(
                Finding(
                    rule_id="D3X-MAN-012",
                    title="Accessibility service declared",
                    severity=Severity.HIGH,
                    category=FindingCategory.PRIVACY,
                    component=component.name,
                    description="The app ships an AccessibilityService, granting it the ability to read screen "
                    "content and perform actions on behalf of the user (common in banking malware).",
                    recommendation="Confirm the accessibility use-case is legitimate and declared in store policy.",
                    cwe="CWE-250",
                )
            )

    return findings


def _component_findings(component: Component, package: AppPackage) -> list[Finding]:
    out: list[Finding] = []
    is_provider = component.type is ComponentType.PROVIDER
    guarded = is_strong_permission(component.permission, package) or (
        is_provider
        and is_strong_permission(component.read_permission, package)
        and is_strong_permission(component.write_permission, package)
    )
    launcher = any(f.is_launcher for f in component.intent_filters)

    if (
        not guarded
        and not launcher
        and not (component.type is ComponentType.RECEIVER and _is_system_only_receiver(component))
    ):
        severity = _COMPONENT_SEVERITY[component.type]
        implicit = "" if component.exported_explicit else " (implicitly, via intent-filter)"
        perm_note = (
            f" It is guarded only by the weak permission {component.permission}." if component.permission else ""
        )
        out.append(
            Finding(
                rule_id="D3X-MAN-004",
                title=f"Exported {component.type.value} without permission: {component.short_name}",
                severity=severity,
                category=FindingCategory.ATTACK_SURFACE,
                component=component.name,
                description=f"{component.name} is exported{implicit}. {_COMPONENT_RISK[component.type]}{perm_note}",
                recommendation='Set android:exported="false" if not needed externally, otherwise protect it with a '
                "signature-level permission and validate all incoming intent data.",
                evidence=", ".join(component.actions[:4]) or None,
                cwe="CWE-926",
                masvs="MASVS-PLATFORM-1",
            )
        )

    if is_provider and component.grant_uri_permissions and not guarded:
        out.append(
            Finding(
                rule_id="D3X-MAN-005",
                title=f"Exported provider grants URI permissions: {component.short_name}",
                severity=Severity.HIGH,
                category=FindingCategory.ATTACK_SURFACE,
                component=component.name,
                description="Exported ContentProvider with grantUriPermissions can leak arbitrary files when combined "
                "with intent redirection (e.g. FileProvider path misconfiguration).",
                recommendation="Do not export providers with grantUriPermissions; restrict FileProvider paths.",
                cwe="CWE-200",
                masvs="MASVS-PLATFORM-1",
            )
        )

    for intent_filter in component.intent_filters:
        if not intent_filter.is_deep_link:
            continue
        custom = [s for s in intent_filter.schemes if s not in ("http", "https", "file", "content")]
        web = [s for s in intent_filter.schemes if s in ("http", "https")]
        local = [s for s in intent_filter.schemes if s in ("file", "content")]
        uris = ", ".join(intent_filter.uris()[:6])
        if local:
            out.append(
                Finding(
                    rule_id="D3X-MAN-013",
                    title=f"Opens {'/'.join(local)} URIs from other apps: {component.short_name}",
                    severity=Severity.LOW,
                    category=FindingCategory.ATTACK_SURFACE,
                    component=component.name,
                    description=f"{component.short_name} accepts {uris} from browsers and other apps. Files and "
                    "content URIs supplied by an attacker may point at the app's own private storage or contain "
                    "crafted payloads (path traversal, parser bugs).",
                    recommendation="Copy input via ContentResolver streams, never trust the URI's path/filename, and "
                    "reject URIs that resolve inside the app's data directory.",
                    evidence=uris,
                    cwe="CWE-22",
                    masvs="MASVS-PLATFORM-1",
                )
            )
        if custom:
            out.append(
                Finding(
                    rule_id="D3X-MAN-007",
                    title=f"Custom URL scheme deep link: {', '.join(custom)}://",
                    severity=Severity.MEDIUM,
                    category=FindingCategory.ATTACK_SURFACE,
                    component=component.name,
                    description=f"{component.short_name} handles {uris}. Custom schemes can be claimed by any app "
                    "(link hijacking) and every parameter is attacker-controlled from a web page.",
                    recommendation="Prefer verified App Links (https + autoVerify). Treat all deep-link parameters as "
                    "untrusted: no auth bypass, open redirects or WebView URL loading.",
                    evidence=uris,
                    cwe="CWE-939",
                    masvs="MASVS-PLATFORM-1",
                )
            )
        if web and not intent_filter.auto_verify:
            out.append(
                Finding(
                    rule_id="D3X-MAN-007",
                    title=f"Unverified App Link on {component.short_name}",
                    severity=Severity.LOW,
                    category=FindingCategory.ATTACK_SURFACE,
                    component=component.name,
                    description=f'http(s) deep links ({uris}) lack android:autoVerify="true"; other apps can register '
                    "the same links and intercept them via the disambiguation dialog.",
                    recommendation='Add autoVerify="true" and publish /.well-known/assetlinks.json.',
                    evidence=uris,
                    cwe="CWE-939",
                )
            )

    if component.type in (ComponentType.ACTIVITY, ComponentType.ACTIVITY_ALIAS) and (
        component.launch_mode in ("singleTask", "singleInstance", "2", "3") and (package.target_sdk or 0) < 30
    ):
        out.append(
            Finding(
                rule_id="D3X-MAN-010",
                title=f"Task hijacking risk (StrandHogg): {component.short_name}",
                severity=Severity.LOW,
                category=FindingCategory.ATTACK_SURFACE,
                component=component.name,
                description=f"launchMode={component.launch_mode} with targetSdk < 30 allows malicious apps to inject "
                "activities into this task via taskAffinity.",
                recommendation='Set android:taskAffinity="" on the application and target API 30+.',
                cwe="CWE-1021",
            )
        )
    return out


# --------------------------------------------------------------------------------------
# Source rules
# --------------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class SourceRule:
    rule_id: str
    title: str
    severity: Severity
    category: FindingCategory
    pattern: re.Pattern[str]
    description: str
    recommendation: str
    cwe: str | None = None
    masvs: str | None = None
    confidence: float = 0.8
    applies_to: tuple[str, ...] = (".java", ".kt", ".smali", ".xml")
    accept: Callable[[re.Match[str]], bool] | None = None
    """Extra check on a regex hit, for what a pattern cannot express."""


_FLAG_MUTABLE = 0x02000000
_INT_LITERAL = re.compile(r"\b(0[xX][0-9a-fA-F]+|\d+)\b")


def _mutable_flags(match: re.Match[str]) -> bool:
    """True when PendingIntent flags include FLAG_MUTABLE, by name or as the number JADX inlines."""
    args = match.group(1)
    if "FLAG_MUTABLE" in args:
        return True
    for lit in _INT_LITERAL.findall(args):
        value = int(lit, 16) if lit.lower().startswith("0x") else int(lit)
        if value >= _FLAG_MUTABLE and value & _FLAG_MUTABLE:
            return True
    return False


def _rx(pattern: str, flags: int = 0) -> re.Pattern[str]:
    return re.compile(pattern, flags | re.MULTILINE)


SOURCE_RULES: tuple[SourceRule, ...] = (
    SourceRule(
        "D3X-SRC-001",
        "Hardcoded AWS access key",
        Severity.HIGH,
        FindingCategory.SECRETS,
        _rx(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b"),
        "An AWS access key ID is embedded in the app.",
        "Revoke the key; never ship cloud credentials. Use a backend token broker.",
        "CWE-798",
        "MASVS-STORAGE-1",
        0.95,
    ),
    SourceRule(
        "D3X-SRC-002",
        "Google API key",
        Severity.LOW,
        FindingCategory.SECRETS,
        _rx(r"\bAIza[0-9A-Za-z\-_]{35}\b"),
        "A Google API key is embedded. If unrestricted it can be abused for billing/quota theft.",
        "Restrict the key by package name + SHA-1 and API scope in Google Cloud console.",
        "CWE-798",
        confidence=0.9,
    ),
    SourceRule(
        "D3X-SRC-003",
        "Embedded private key",
        Severity.CRITICAL,
        FindingCategory.SECRETS,
        # Header alone is how key parsers recognise formats; require actual base64 key material after it.
        _rx(
            r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----"
            r"(?:\\[rn]|\s|\"\s*\+\s*\")*[A-Za-z0-9+/=]{48,}"
        ),
        "A PEM private key is shipped inside the APK.",
        "Remove the key and rotate it; keep private keys server-side or in Android Keystore.",
        "CWE-321",
        "MASVS-CRYPTO-2",
        0.95,
    ),
    SourceRule(
        "D3X-SRC-004",
        "Hardcoded credential-like string",
        Severity.MEDIUM,
        FindingCategory.SECRETS,
        _rx(
            r"""(?i)\b(?:api_?key|secret(?:_?key)?|access_?token|auth_?token|passw(?:or)?d|client_?secret)\b"""
            r"""\s*[:=]\s*"([A-Za-z0-9_\-+/=.]{12,})\""""
        ),
        "A variable named like a secret is assigned a literal value.",
        "Move secrets out of the client; fetch short-lived tokens from your backend.",
        "CWE-798",
        "MASVS-STORAGE-1",
        0.55,
    ),
    SourceRule(
        "D3X-SRC-005",
        "TrustManager accepts all certificates",
        Severity.HIGH,
        FindingCategory.NETWORK,
        # The X509TrustManager overrides take (chain, authType[, socket|engine]); no-arg methods are unrelated.
        _rx(r"void\s+checkServerTrusted\s*\([^),]+,[^)]*\)\s*(?:throws\s+[\w.,\s]+)?\{\s*\}"),
        "An X509TrustManager with an empty checkServerTrusted() disables TLS certificate validation.",
        "Use the platform default TrustManager; implement certificate pinning via network security config.",
        "CWE-295",
        "MASVS-NETWORK-1",
        0.9,
        (".java", ".kt"),
    ),
    SourceRule(
        "D3X-SRC-006",
        "HostnameVerifier accepts any host",
        Severity.HIGH,
        FindingCategory.NETWORK,
        _rx(
            r"ALLOW_ALL_HOSTNAME_VERIFIER|AllowAllHostnameVerifier|"
            r"boolean\s+verify\s*\(\s*String\s+\w+\s*,\s*SSLSession\s+\w+\s*\)\s*\{\s*return\s+true;"
        ),
        "Hostname verification is disabled, enabling trivial MITM.",
        "Remove the custom HostnameVerifier and use the default.",
        "CWE-297",
        "MASVS-NETWORK-1",
        0.9,
        (".java", ".kt"),
    ),
    SourceRule(
        "D3X-SRC-007",
        "WebView ignores SSL errors",
        Severity.HIGH,
        FindingCategory.WEBVIEW,
        _rx(r"onReceivedSslError\s*\([^)]*\)\s*\{[^}]{0,200}?\.proceed\s*\(\s*\)", re.DOTALL),
        "WebViewClient.onReceivedSslError() calls handler.proceed(), silently accepting invalid certs.",
        "Call handler.cancel() and surface the error.",
        "CWE-295",
        "MASVS-NETWORK-1",
        0.9,
        (".java", ".kt"),
    ),
    SourceRule(
        "D3X-SRC-008",
        "WebView JavaScript bridge exposed",
        Severity.MEDIUM,
        FindingCategory.WEBVIEW,
        _rx(r"\.addJavascriptInterface\s*\("),
        "addJavascriptInterface exposes Java methods to JavaScript; content loaded from untrusted origins "
        "can invoke them.",
        "Only load trusted, https content in bridged WebViews and annotate a minimal API surface.",
        "CWE-749",
        "MASVS-PLATFORM-2",
        0.7,
        (".java", ".kt"),
    ),
    SourceRule(
        "D3X-SRC-009",
        "WebView universal file access",
        Severity.HIGH,
        FindingCategory.WEBVIEW,
        _rx(r"setAllow(?:Universal|File)AccessFromFileURLs\s*\(\s*true\s*\)"),
        "file:// pages can read arbitrary files or cross-origin content.",
        "Disable file URL access; serve local content with WebViewAssetLoader.",
        "CWE-200",
        "MASVS-PLATFORM-2",
        0.9,
        (".java", ".kt"),
    ),
    SourceRule(
        "D3X-SRC-010",
        "World-readable/writable file mode",
        Severity.HIGH,
        FindingCategory.STORAGE,
        _rx(r"MODE_WORLD_(?:READABLE|WRITEABLE)"),
        "Files created with world-accessible modes are readable by every app on the device.",
        "Use MODE_PRIVATE and share data via FileProvider.",
        "CWE-276",
        "MASVS-STORAGE-2",
        0.9,
        (".java", ".kt"),
    ),
    SourceRule(
        "D3X-SRC-011",
        "Weak cipher / ECB mode",
        Severity.MEDIUM,
        FindingCategory.CRYPTO,
        _rx(
            r"Cipher\.getInstance\s*\(\s*\"(?:DES|DESede|RC4|ARCFOUR|Blowfish|AES)(?:/ECB[^\"]*)?\"\s*\)|"
            r"Cipher\.getInstance\s*\(\s*\"[A-Za-z0-9]+/ECB/[^\"]*\""
        ),
        'Broken algorithm or ECB mode (default for bare "AES") leaks plaintext structure.',
        "Use AES/GCM/NoPadding with random 12-byte IVs, keys from Android Keystore.",
        "CWE-327",
        "MASVS-CRYPTO-1",
        0.85,
        (".java", ".kt"),
    ),
    SourceRule(
        "D3X-SRC-012",
        "Weak hash algorithm",
        Severity.LOW,
        FindingCategory.CRYPTO,
        _rx(r"MessageDigest\.getInstance\s*\(\s*\"(?:MD5|MD4|SHA-?1)\"\s*\)"),
        "MD5/SHA-1 are collision-prone; unsafe for integrity or password hashing.",
        "Use SHA-256+ for integrity, and Argon2/scrypt/PBKDF2 for passwords.",
        "CWE-328",
        "MASVS-CRYPTO-1",
        0.6,
        (".java", ".kt"),
    ),
    SourceRule(
        "D3X-SRC-013",
        "SQL query built by string concatenation",
        Severity.MEDIUM,
        FindingCategory.INJECTION,
        _rx(r"\.(?:rawQuery|execSQL)\s*\(\s*\"[^\"]*\"\s*\+"),
        "Concatenated SQL in rawQuery/execSQL is injectable, especially behind exported providers.",
        "Use parameterized queries (selectionArgs / bind args).",
        "CWE-89",
        "MASVS-CODE-4",
        0.75,
        (".java", ".kt"),
    ),
    SourceRule(
        "D3X-SRC-014",
        "Dynamic code loading",
        Severity.LOW,
        FindingCategory.CODE,
        _rx(r"new\s+(?:DexClassLoader|PathClassLoader|InMemoryDexClassLoader)\s*\("),
        "Code is loaded at runtime; if the source is writable or remote, this enables code injection.",
        "Load only from app-private, integrity-verified locations.",
        "CWE-94",
        "MASVS-CODE-4",
        0.6,
        (".java", ".kt"),
    ),
    SourceRule(
        "D3X-SRC-015",
        "Shell command execution",
        Severity.LOW,
        FindingCategory.INJECTION,
        _rx(r"Runtime\.getRuntime\(\)\.exec\s*\("),
        "Runtime.exec() runs OS commands; with untrusted input this is command injection.",
        "Avoid shell execution or strictly validate arguments.",
        "CWE-78",
        "MASVS-CODE-4",
        0.5,
        (".java", ".kt"),
    ),
    SourceRule(
        "D3X-SRC-016",
        "Sensitive data written to logcat",
        Severity.LOW,
        FindingCategory.PRIVACY,
        _rx(r"Log\.[dviwe]\s*\([^;\n]*(?i:password|passwd|token|secret|session|cookie)"),
        "Logging credentials or tokens exposes them via logcat and bug reports.",
        "Strip sensitive logging from release builds (R8 -assumenosideeffects).",
        "CWE-532",
        "MASVS-STORAGE-2",
        0.6,
        (".java", ".kt"),
    ),
    SourceRule(
        "D3X-SRC-017",
        "Cleartext HTTP endpoint",
        Severity.LOW,
        FindingCategory.NETWORK,
        _rx(
            r"\"http://(?!localhost|127\.0\.0\.1|10\.0\.2\.2|schemas\.|www\.w3\.org|xml\.org|ns\.adobe\.com|"
            r"apache\.org|example\.(?:com|org))[A-Za-z0-9.\-]+[^\"]*\""
        ),
        "A hardcoded http:// URL suggests unencrypted network communication.",
        "Use https:// endpoints exclusively.",
        "CWE-319",
        "MASVS-NETWORK-1",
        0.5,
        (".java", ".kt", ".xml"),
    ),
    SourceRule(
        "D3X-SRC-018",
        "Firebase Realtime Database URL",
        Severity.INFO,
        FindingCategory.SECRETS,
        _rx(r"https://[a-z0-9\-]+\.(?:firebaseio\.com|firebasedatabase\.app)"),
        "A Firebase database URL is embedded; verify its security rules do not allow public read/write.",
        "Audit Firebase rules; test '<url>/.json' for unauthenticated access.",
        "CWE-284",
        None,
        0.7,
    ),
    SourceRule(
        "D3X-SRC-019",
        "Mutable/implicit PendingIntent",
        Severity.LOW,
        FindingCategory.CODE,
        _rx(r"PendingIntent\.get(?:Activity|Service|ForegroundService|Broadcast)\s*\(([^;]*)\)"),
        "Mutable PendingIntents wrapping implicit intents can be hijacked and redirected.",
        "Use FLAG_IMMUTABLE and explicit intents.",
        "CWE-927",
        "MASVS-PLATFORM-1",
        0.6,
        (".java", ".kt"),
        _mutable_flags,
    ),
    SourceRule(
        "D3X-SRC-020",
        "Intent redirection (nested Intent forwarding)",
        Severity.MEDIUM,
        FindingCategory.ATTACK_SURFACE,
        _rx(
            r"start(?:Activity|Service)\s*\(\s*\(?\s*(?:\(Intent\)\s*)?\w*\.?getIntent\(\)\s*\.\s*"
            r"getParcelableExtra\s*\("
        ),
        "An Intent received from outside is forwarded verbatim, letting attackers reach private components.",
        "Never launch intents taken from extras; validate target component and strip grant flags.",
        "CWE-940",
        "MASVS-PLATFORM-1",
        0.8,
        (".java", ".kt"),
    ),
)

LIBRARY_PREFIXES: tuple[str, ...] = (
    "android/",
    "androidx/",
    "kotlin/",
    "kotlinx/",
    "com/google/",
    "com/android/",
    "okhttp3/",
    "okio/",
    "retrofit2/",
    "io/reactivex/",
    "org/intellij/",
    "org/jetbrains/",
    "com/squareup/",
    "com/facebook/",
    "dagger/",
    "javax/",
    "j$/",
    "io/grpc/",
    "org/apache/",
    "com/bumptech/",
    "io/sentry/",
    "com/fasterxml/",
    "org/json/",
    "com/airbnb/",
    "io/flutter/",
    "com/crashlytics/",
    "com/appsflyer/",
    "com/adjust/",
    "org/conscrypt/",
    "org/bouncycastle/",
    "org/spongycastle/",
    "org/slf4j/",
    "io/ktor/",
    "coil/",
    "org/chromium/",
)

MAX_FILE_BYTES = 1_500_000
MAX_HITS_PER_RULE = 30


@dataclass(slots=True)
class SourceScanStats:
    files_scanned: int = 0
    files_skipped: int = 0
    hits_suppressed: int = 0


def _is_library(rel: str) -> bool:
    return rel.startswith(LIBRARY_PREFIXES)


def _line_at(text: str, index: int) -> tuple[int, str]:
    line_no = text.count("\n", 0, index) + 1
    start = text.rfind("\n", 0, index) + 1
    end = text.find("\n", index)
    snippet = text[start : end if end != -1 else len(text)].strip()
    return line_no, snippet[:240]


def scan_sources(
    files: Iterable[Path],
    root: Path,
    *,
    include_libraries: bool = False,
    rules: tuple[SourceRule, ...] = SOURCE_RULES,
) -> tuple[list[Finding], SourceScanStats]:
    """Run regex rules over decompiled sources/resources. CPU-bound: call via ``asyncio.to_thread``."""
    stats = SourceScanStats()
    per_rule: dict[str, int] = defaultdict(int)
    seen: set[tuple[str, str]] = set()
    findings: list[Finding] = []

    for path in files:
        try:
            rel = path.relative_to(root).as_posix()
        except ValueError:
            rel = path.name
        if not include_libraries and _is_library(rel):
            stats.files_skipped += 1
            continue
        try:
            if path.stat().st_size > MAX_FILE_BYTES:
                stats.files_skipped += 1
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            stats.files_skipped += 1
            continue
        stats.files_scanned += 1

        for rule in rules:
            if path.suffix not in rule.applies_to:
                continue
            for match in rule.pattern.finditer(text):
                if rule.accept is not None and not rule.accept(match):
                    continue
                line_no, snippet = _line_at(text, match.start())
                dedupe_key = (rule.rule_id, match.group(0)[:120])
                if rule.category is FindingCategory.SECRETS and dedupe_key in seen:
                    continue
                seen.add(dedupe_key)
                if per_rule[rule.rule_id] >= MAX_HITS_PER_RULE:
                    stats.hits_suppressed += 1
                    continue
                per_rule[rule.rule_id] += 1
                findings.append(
                    Finding(
                        rule_id=rule.rule_id,
                        title=rule.title,
                        severity=rule.severity,
                        category=rule.category,
                        description=rule.description,
                        recommendation=rule.recommendation,
                        file=rel,
                        line=line_no,
                        evidence=snippet,
                        cwe=rule.cwe,
                        masvs=rule.masvs,
                        confidence=rule.confidence,
                    )
                )
    return findings, stats


def sort_findings(findings: Iterable[Finding]) -> list[Finding]:
    unique: dict[str, Finding] = {}
    for f in findings:
        unique.setdefault(f.id, f)
    return sorted(
        unique.values(), key=lambda f: (-f.severity.rank, -f.confidence, f.rule_id, f.file or "", f.line or 0)
    )
