"""Optional adapters for independently installed Solidity security tools."""

from __future__ import annotations

import json
from pathlib import Path
import shutil
import subprocess
from typing import Iterable

from .analyzer import Finding


def available_tools() -> list[str]:
    return [name for name in ("slither", "myth") if shutil.which(name)]


def _severity(value: str) -> str:
    normalized = value.lower()
    if normalized in {"critical", "high", "medium", "low", "informational"}:
        return normalized
    if normalized in {"error"}:
        return "high"
    if normalized in {"warning"}:
        return "medium"
    return "low"


def _run(command: list[str], timeout: int = 300) -> tuple[bool, str]:
    try:
        result = subprocess.run(command, capture_output=True, text=True, timeout=timeout, check=False)
        return result.returncode == 0, result.stdout or result.stderr
    except (OSError, subprocess.TimeoutExpired):
        return False, ""


def run_external_tools(paths: Iterable[Path]) -> tuple[list[Finding], list[str]]:
    findings: list[Finding] = []
    errors: list[str] = []
    target = next((path for path in paths if path.exists()), None)
    if target is None:
        return findings, ["No existing path was provided for external analyzers"]

    if shutil.which("slither"):
        success, output = _run(["slither", str(target), "--json", "-"])
        if success:
            try:
                payload = json.loads(output)
                for detector in payload.get("results", {}).get("detectors", []):
                    location = detector.get("elements", [{}])[0].get("source_mapping", {})
                    findings.append(Finding(
                        f"SLITHER-{detector.get('check', 'unknown')}",
                        detector.get("check", "Slither finding").replace("-", " ").title(),
                        _severity(detector.get("impact", "medium")),
                        "external",
                        location.get("filename_short", str(target)),
                        int(location.get("lines", [1])[0] or 1),
                        detector.get("description", "")[:180],
                        detector.get("description", ""),
                        "Review and remediate according to Slither's advisory.",
                    ))
            except (ValueError, TypeError, KeyError) as exc:
                errors.append(f"Slither output could not be parsed: {exc}")
        else:
            errors.append("Slither did not complete successfully")

    if shutil.which("myth"):
        candidates = [path for path in paths if path.is_file() and path.suffix.lower() == ".sol"]
        target_file = candidates[0] if candidates else target
        success, output = _run(["myth", "analyze", str(target_file), "-o", "json"])
        if success:
            try:
                payload = json.loads(output)
                issues = payload.get("issues", [])
                if isinstance(payload, list):
                    issues = payload
                for issue in issues:
                    finding = issue if isinstance(issue, dict) else {}
                    location = finding.get("locations", [{}])[0]
                    findings.append(Finding(
                        f"MYTH-{finding.get('swc-id', 'unknown')}",
                        finding.get("title", "Mythril finding"),
                        _severity(finding.get("severity", "medium")),
                        "external",
                        location.get("sourceMap", str(target_file)),
                        int(location.get("lineno", 1) or 1),
                        finding.get("description", "")[:180],
                        finding.get("description", ""),
                        "Review the Mythril report and verify with tests.",
                    ))
            except (ValueError, TypeError, KeyError) as exc:
                errors.append(f"Mythril output could not be parsed: {exc}")
        else:
            errors.append("Mythril did not complete successfully")
    return findings, errors
