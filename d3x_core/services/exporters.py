"""Report exporters (SARIF 2.1.0 for GitHub code scanning / CI gates)."""

from __future__ import annotations

from typing import Any

from d3x_core import __version__
from d3x_core.domain.entities import Severity
from d3x_core.domain.jobs import AnalysisReport

_SARIF_LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}
_SECURITY_SEVERITY = {
    Severity.CRITICAL: "9.5",
    Severity.HIGH: "8.0",
    Severity.MEDIUM: "5.5",
    Severity.LOW: "3.0",
    Severity.INFO: "0.0",
}


def to_sarif(report: AnalysisReport) -> dict[str, Any]:
    rules: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    for f in report.findings:
        rules.setdefault(
            f.rule_id,
            {
                "id": f.rule_id,
                "name": f.rule_id.replace("-", ""),
                "shortDescription": {"text": f.title},
                "help": {"text": f.recommendation or f.description},
                "properties": {
                    "tags": [t for t in ("security", f.category.value, f.cwe, f.masvs) if t],
                    "security-severity": _SECURITY_SEVERITY[f.severity],
                },
            },
        )
        location_uri = f.file or "AndroidManifest.xml"
        region = {"startLine": f.line} if f.line else {}
        results.append(
            {
                "ruleId": f.rule_id,
                "level": _SARIF_LEVEL[f.severity],
                "message": {"text": f"{f.title}: {f.description}"},
                "partialFingerprints": {"d3xFindingId": f.id},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": location_uri},
                            **({"region": region} if region else {}),
                        },
                        **({"logicalLocations": [{"fullyQualifiedName": f.component}]} if f.component else {}),
                    }
                ],
                "properties": {
                    "severity": f.severity.value,
                    "source": f.source.value,
                    "confidence": f.confidence,
                    **({"aiVerdict": f.ai_verdict.value} if f.ai_verdict else {}),
                },
            }
        )
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "d3x",
                        "version": __version__,
                        "informationUri": "https://github.com/b44x/d3x",
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
                "properties": {
                    "package": report.package.package_name,
                    "sha256": report.package.sha256,
                    "riskScore": report.risk_score,
                },
            }
        ],
    }
