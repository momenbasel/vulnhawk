from __future__ import annotations

import json
from collections import Counter

from vulnhawk.models import ScanResult, Severity


def render(result: ScanResult, output: str) -> str:
    counts = Counter(finding.severity for finding in result.findings)
    totals = {
        "files_scanned": result.files_scanned,
        "chunks_analyzed": result.chunks_analyzed,
        "total_findings": len(result.findings),
        "errors": len(result.errors),
    }
    by_severity = {severity.value: counts[severity] for severity in Severity}
    if output == "json":
        return json.dumps({"summary": {**totals, **by_severity}}, indent=2)

    markdown = output == "markdown"
    lines = ["# VulnHawk summary" if markdown else "VulnHawk summary", ""]
    if result.errors:
        lines.extend(["Incomplete scan. Review errors privately before sharing results.", ""])
    for key, value in totals.items():
        label = key.replace("_", " ").capitalize()
        lines.append(f"{'- ' if markdown else ''}{label}: {value}")
    lines.append("")
    if markdown:
        lines.extend(["| Severity | Count |", "| --- | ---: |"])
    for severity, count in by_severity.items():
        label = severity.capitalize()
        lines.append(f"| {label} | {count} |" if markdown else f"{label}: {count}")
    return "\n".join(lines)
