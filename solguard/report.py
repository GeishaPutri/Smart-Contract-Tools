"""Report renderers for terminal and machine-readable output."""

from __future__ import annotations

import csv
import io
import json
from pathlib import Path
from typing import Iterable

from .analyzer import Finding, finding_to_dict


SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "informational": 4}
POTENTIAL_GAPS = [
    "Access control and privileged-role flow",
    "Cross-contract economic assumptions and oracle/DEX behavior",
    "Upgradeability, storage layout, and initialization",
    "Compiler/runtime assumptions, external integrations, and unusual token behavior",
    "Invariant, fuzz, differential, and mainnet-fork test coverage",
]


def render_terminal(findings: Iterable[Finding], elapsed: float) -> str:
    findings = list(findings)
    counts = {name: 0 for name in SEVERITY_ORDER}
    for finding in findings:
        counts[finding.severity] += 1
    lines = [
        "",
        "SolGuard security scan",
        "=" * 22,
        f"Findings: {len(findings)} | Critical: {counts['critical']} | High: {counts['high']} "
        f"| Medium: {counts['medium']} | Low: {counts['low']} | Info: {counts['informational']}",
    ]
    if not findings:
        lines.append("No heuristic findings detected.")
    for finding in findings:
        lines.extend([
            "",
            f"[{finding.severity.upper()}] {finding.rule_id} {finding.title}",
            f"  Location: {finding.file}:{finding.line}",
            f"  Evidence: {finding.excerpt}",
            f"  Why: {finding.description}",
            f"  Fix: {finding.remediation}",
        ])
    lines.extend(["", "Potential review gaps:", *[f"  - {gap}" for gap in POTENTIAL_GAPS]])
    lines.append("")
    lines.append(f"Completed in {elapsed:.2f}s. Review findings manually; heuristics can miss or over-report issues.")
    return "\n".join(lines)


def render_json(findings: Iterable[Finding]) -> str:
    return json.dumps([finding_to_dict(f) for f in findings], indent=2)


def render_csv(findings: Iterable[Finding]) -> str:
    output = io.StringIO()
    rows = [finding_to_dict(f) for f in findings]
    if not rows:
        return ""
    writer = csv.DictWriter(output, fieldnames=list(rows[0]))
    writer.writeheader()
    writer.writerows(rows)
    return output.getvalue()


def render_sarif(findings: Iterable[Finding]) -> str:
    rules = []
    seen = set()
    results = []
    for finding in findings:
        if finding.rule_id not in seen:
            seen.add(finding.rule_id)
            rules.append({
                "id": finding.rule_id,
                "shortDescription": {"text": finding.title},
                "help": {"text": finding.remediation},
                "properties": {"severity": finding.severity},
            })
        results.append({
            "ruleId": finding.rule_id,
            "level": "error" if finding.severity in {"critical", "high"} else "warning",
            "message": {"text": finding.description},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": finding.file.replace("\\", "/")},
                "region": {"startLine": finding.line},
            }}],
        })
    return json.dumps({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "SolGuard", "rules": rules}},
            "results": results,
            "properties": {"potentialReviewGaps": POTENTIAL_GAPS},
        }],
    }, indent=2)


def write_report(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
