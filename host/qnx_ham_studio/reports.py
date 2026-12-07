"""CI-ready JUnit XML, Markdown audit report, and SHA-256 evidence manifest generators."""

from __future__ import annotations

import hashlib
import json
import urllib.parse
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import __version__
from .auditor import AuditReport
from .c_scanner import CScanReport
from .image_checker import ImageCheckReport

SARIF_SCHEMA_URL = "https://json.schemastore.org/sarif-2.1.0.json"


def _sarif_level(severity: str) -> str:
    return "error" if severity == "ERROR" else "warning"


def _sarif_uri(path_str: str) -> str:
    normalized = str(path_str or "unknown").replace("\\", "/").lstrip("/")
    if len(normalized) >= 2 and normalized[1] == ":":
        normalized = Path(path_str).name
    return urllib.parse.quote(normalized, safe="/._-~")


def audit_to_sarif(report: AuditReport, artifact_uri: str = "ha-topology.yaml") -> str:
    """Serialize YAML topology SPOF audit findings to SARIF 2.1.0 JSON for GitHub Code Scanning."""
    rules: list[dict[str, Any]] = []
    rule_indices: dict[str, int] = {}
    results: list[dict[str, Any]] = []
    safe_uri = _sarif_uri(artifact_uri)
    for f in report.findings:
        if f.rule_id not in rule_indices:
            rule_indices[f.rule_id] = len(rules)
            rules.append(
                {
                    "id": f.rule_id,
                    "shortDescription": {"text": f"QNX 8.0 HAM Topology Rule {f.rule_id}"},
                    "fullDescription": {"text": f.title},
                    "help": {"text": f"QNX API: {f.qnx_api_ref}\nSuggested Fix: {f.suggested_fix}"},
                    "defaultConfiguration": {"level": _sarif_level(f.severity)},
                }
            )
        results.append(
            {
                "ruleId": f.rule_id,
                "ruleIndex": rule_indices[f.rule_id],
                "level": _sarif_level(f.severity),
                "message": {"text": f"[{f.path}] {f.title} - {f.detail} (Fix: {f.suggested_fix})"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": safe_uri},
                            "region": {"startLine": 1},
                        }
                    }
                ],
            }
        )
    sarif = {
        "$schema": SARIF_SCHEMA_URL,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "QNX-HAM Studio Topology Auditor",
                        "version": __version__,
                        "informationUri": "https://github.com/e2289450629/qnx-ham-studio",
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2) + "\n"


def c_scan_to_sarif(report: CScanReport) -> str:
    """Serialize QNX 8.0 C/C++ HAM scanner findings to SARIF 2.1.0 JSON."""
    rules: list[dict[str, Any]] = []
    rule_indices: dict[str, int] = {}
    results: list[dict[str, Any]] = []
    for f in report.findings:
        if f.rule_id not in rule_indices:
            rule_indices[f.rule_id] = len(rules)
            rules.append(
                {
                    "id": f.rule_id,
                    "shortDescription": {"text": f"QNX 8.0 C/C++ Rule {f.rule_id}"},
                    "fullDescription": {"text": f.qnx_api_ref},
                    "help": {"text": f"QNX API: {f.qnx_api_ref}\nSuggested Fix: {f.suggested_fix}"},
                    "defaultConfiguration": {"level": _sarif_level(f.severity)},
                }
            )
        loc: dict[str, Any] = {
            "physicalLocation": {
                "artifactLocation": {"uri": _sarif_uri(f.file)},
                "region": {"startLine": max(1, int(f.line))},
            }
        }
        if f.snippet:
            loc["physicalLocation"]["region"]["snippet"] = {"text": f.snippet}
        results.append(
            {
                "ruleId": f.rule_id,
                "ruleIndex": rule_indices[f.rule_id],
                "level": _sarif_level(f.severity),
                "message": {"text": f"{f.title} - {f.detail} (Fix: {f.suggested_fix})"},
                "locations": [loc],
            }
        )
    sarif = {
        "$schema": SARIF_SCHEMA_URL,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "QNX-HAM Studio C/C++ Scanner",
                        "version": __version__,
                        "informationUri": "https://github.com/e2289450629/qnx-ham-studio",
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2) + "\n"


def c_scan_to_junit_xml(report: CScanReport) -> str:
    """Serialize QNX 8.0 C/C++ scanner findings to JUnit XML for CI gates."""
    suite = ET.Element(
        "testsuite",
        attrib={
            "name": f"qnx-ham-cscan:{report.target}",
            "tests": str(max(1, len(report.findings))),
            "failures": str(report.error_count),
            "errors": "0",
            "timestamp": datetime.now(timezone.utc).isoformat(),
        },
    )
    if not report.findings:
        ET.SubElement(
            suite,
            "testcase",
            attrib={"classname": report.target, "name": "QNXC001-QNXC012:all_rules"},
        )
    else:
        for f in report.findings:
            tc = ET.SubElement(
                suite,
                "testcase",
                attrib={"classname": f.file, "name": f"{f.rule_id}:{f.file}:{f.line}"},
            )
            if f.severity == "ERROR":
                fail = ET.SubElement(tc, "failure", attrib={"type": f.rule_id, "message": f.title})
                fail.text = (
                    f"{f.detail}\nCode: {f.snippet}\nQNX API: {f.qnx_api_ref}\nFix: {f.suggested_fix}"
                )
            else:
                out = ET.SubElement(tc, "system-out")
                out.text = f"WARNING [{f.rule_id}] {f.file}:{f.line} {f.title}: {f.suggested_fix}"
    return '<?xml version="1.0" encoding="UTF-8"?>\n' + ET.tostring(suite, encoding="unicode")


def image_check_to_sarif(report: ImageCheckReport) -> str:
    """Serialize QNX 8.0 IFS/mkqnximage checker findings to SARIF 2.1.0 JSON."""
    rules: list[dict[str, Any]] = []
    rule_indices: dict[str, int] = {}
    results: list[dict[str, Any]] = []
    for f in report.findings:
        if f.rule_id not in rule_indices:
            rule_indices[f.rule_id] = len(rules)
            rules.append(
                {
                    "id": f.rule_id,
                    "shortDescription": {"text": f"QNX 8.0 Image Rule {f.rule_id}"},
                    "fullDescription": {"text": f.qnx_ref},
                    "help": {"text": f"QNX Ref: {f.qnx_ref}\nSuggested Fix: {f.suggested_fix}"},
                    "defaultConfiguration": {"level": _sarif_level(f.severity)},
                }
            )
        loc: dict[str, Any] = {
            "physicalLocation": {
                "artifactLocation": {"uri": _sarif_uri(f.file)},
                "region": {"startLine": max(1, int(f.line))},
            }
        }
        if f.snippet:
            loc["physicalLocation"]["region"]["snippet"] = {"text": f.snippet}
        results.append(
            {
                "ruleId": f.rule_id,
                "ruleIndex": rule_indices[f.rule_id],
                "level": _sarif_level(f.severity),
                "message": {"text": f"{f.title} - {f.detail} (Fix: {f.suggested_fix})"},
                "locations": [loc],
            }
        )
    sarif = {
        "$schema": SARIF_SCHEMA_URL,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "QNX-HAM Studio Image Checker",
                        "version": __version__,
                        "informationUri": "https://github.com/e2289450629/qnx-ham-studio",
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2) + "\n"


def image_check_to_junit_xml(report: ImageCheckReport) -> str:
    """Serialize QNX 8.0 IFS/mkqnximage checker findings to JUnit XML."""
    suite = ET.Element(
        "testsuite",
        attrib={
            "name": f"qnx-ham-image:{report.target}",
            "tests": str(max(1, len(report.findings))),
            "failures": str(report.error_count),
            "errors": "0",
            "timestamp": datetime.now(timezone.utc).isoformat(),
        },
    )
    if not report.findings:
        ET.SubElement(
            suite,
            "testcase",
            attrib={"classname": report.target, "name": "QNXIMG001-QNXIMG006:all_rules"},
        )
    else:
        for f in report.findings:
            tc = ET.SubElement(
                suite,
                "testcase",
                attrib={"classname": f.file, "name": f"{f.rule_id}:{f.file}:{f.line}"},
            )
            if f.severity == "ERROR":
                fail = ET.SubElement(tc, "failure", attrib={"type": f.rule_id, "message": f.title})
                fail.text = f"{f.detail}\nQNX Ref: {f.qnx_ref}\nFix: {f.suggested_fix}"
            else:
                out = ET.SubElement(tc, "system-out")
                out.text = f"WARNING [{f.rule_id}] {f.title}: {f.suggested_fix}"
    return '<?xml version="1.0" encoding="UTF-8"?>\n' + ET.tostring(suite, encoding="unicode")


def audit_to_junit_xml(report: AuditReport) -> str:
    """Serialize static SPOF audit findings to JUnit XML for CI pipelines."""
    suite = ET.Element(
        "testsuite",
        attrib={
            "name": f"qnx-ham-audit:{report.topology_name}",
            "tests": str(max(1, len(report.findings))),
            "failures": str(report.error_count),
            "errors": "0",
            "timestamp": datetime.now(timezone.utc).isoformat(),
        },
    )
    if not report.findings:
        ET.SubElement(
            suite,
            "testcase",
            attrib={"classname": report.topology_name, "name": "HAM001-HAM012:all_rules"},
        )
    else:
        for finding in report.findings:
            tc = ET.SubElement(
                suite,
                "testcase",
                attrib={
                    "classname": report.topology_name,
                    "name": f"{finding.rule_id}:{finding.path}",
                },
            )
            if finding.severity == "ERROR":
                fail = ET.SubElement(
                    tc,
                    "failure",
                    attrib={"type": finding.rule_id, "message": finding.title},
                )
                fail.text = (
                    f"{finding.detail}\n"
                    f"QNX API: {finding.qnx_api_ref}\n"
                    f"Suggested Fix: {finding.suggested_fix}"
                )
            else:
                out = ET.SubElement(tc, "system-out")
                out.text = f"WARNING [{finding.rule_id}] {finding.title}: {finding.suggested_fix}"
    return '<?xml version="1.0" encoding="UTF-8"?>\n' + ET.tostring(suite, encoding="unicode")


def proof_to_junit_xml(summary: dict[str, Any]) -> str:
    """Serialize live QNX 8.0 fault-injection proof trials to JUnit XML."""
    scenarios = summary.get("scenarios", [])
    total = sum(s.get("trials", 0) for s in scenarios)
    failures = sum(s.get("trials", 0) - s.get("managed_passed", 0) for s in scenarios)
    suite = ET.Element(
        "testsuite",
        attrib={
            "name": f"qnx-ham-proof:{summary.get('topology', 'aegis-telemetry-ha')}",
            "tests": str(total),
            "failures": str(failures),
            "errors": "0",
            "timestamp": summary.get("generated_at", datetime.now(timezone.utc).isoformat()),
        },
    )
    for sc in scenarios:
        for trial in sc.get("results", []):
            tc = ET.SubElement(
                suite,
                "testcase",
                attrib={
                    "classname": sc["id"],
                    "name": f"{sc['id']}_trial_{trial['trial']:02d}",
                },
            )
            if not trial.get("passed", False):
                fail = ET.SubElement(
                    tc,
                    "failure",
                    attrib={"type": "HAMRecoveryFailure", "message": trial.get("reason", "Failed assertion")},
                )
                fail.text = json.dumps(trial, indent=2)
    return '<?xml version="1.0" encoding="UTF-8"?>\n' + ET.tostring(suite, encoding="unicode")


def proof_to_markdown(summary: dict[str, Any]) -> str:
    """Render a Section 4.6(i)-compliant functional verification report in Markdown."""
    lines = [
        f"# QNX-HAM Studio Verification Report: `{summary.get('topology', 'aegis-telemetry-ha')}`",
        "",
        f"- **Generated (UTC):** `{summary.get('generated_at', '')}`",
        f"- **Target Environment:** `{summary.get('target', 'QNX OS 8.0 x86_64 (QEMU)')}`",
        f"- **Compliance Notice (QDL v7 Section 4.6(i)):** Functional application recovery counts only; zero QNX OS latency benchmarks or cross-OS comparisons.",
        "",
        "## Summary Matrix",
        "",
        "| Scenario | Trials | Unguarded Baseline Failures | QNX-HAM Managed Passed | Client Crashes | Orphan FDs / Processes |",
        "|---|---:|---:|---:|---:|---:|",
    ]
    for sc in summary.get("scenarios", []):
        lines.append(
            f"| `{sc['id']}` ({sc['label']}) | {sc['trials']} | "
            f"{sc['baseline_failed']}/{sc['trials']} | "
            f"**{sc['managed_passed']}/{sc['trials']}** | "
            f"{sc.get('client_crashes', 0)} | {sc.get('orphan_leaks', 0)} |"
        )
    lines.extend(
        [
            "",
            f"**Overall Functional Proof:** `{summary.get('total_managed_passed', 0)}/{summary.get('total_trials', 0)}` "
            f"managed self-healing trials passed vs. `{summary.get('total_baseline_failed', 0)}/{summary.get('total_trials', 0)}` "
            "unguarded/FD-leak baseline failures.",
        ]
    )
    checks = summary.get("security_checks") or {}
    if checks:
        passed_checks = sum(1 for v in checks.values() if v)
        lines.extend(["", f"## Live Microkernel & Hardening Checks (`{passed_checks}/{len(checks)}` PASS)", ""])
        for k, v in checks.items():
            lines.append(f"- `{k}`: **{'PASS' if v else 'FAIL'}**")
    return "\n".join(lines) + "\n"


def write_sha256_manifest(directory: str | Path) -> Path:
    """Create a deterministic SHA-256 manifest of all evidence files in directory."""
    root = Path(directory)
    manifest_path = root / "SHA256SUMS.txt"
    entries: list[str] = []
    for path in sorted(root.rglob("*")):
        if not path.is_file() or path.name == "SHA256SUMS.txt":
            continue
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        rel = path.relative_to(root).as_posix()
        entries.append(f"{digest}  {rel}")
    manifest_path.write_text("\n".join(entries) + "\n", encoding="utf-8", newline="\n")
    return manifest_path


def verify_sha256_manifest(
    directory: str | Path,
    required_files: tuple[str, ...] | None = None,
) -> tuple[bool, list[str]]:
    """Verify every file recorded in SHA256SUMS.txt (and optional required files) against its SHA-256 digest."""
    root = Path(directory).resolve()
    manifest_path = root / "SHA256SUMS.txt"
    if not manifest_path.exists():
        return False, ["SHA256SUMS.txt is missing"]

    errors: list[str] = []
    checked_names: set[str] = set()
    for lineno, line in enumerate(manifest_path.read_text(encoding="utf-8").splitlines(), start=1):
        stripped = line.strip()
        if not stripped:
            continue
        parts = stripped.split(None, 1)
        if len(parts) != 2:
            errors.append(f"SHA256SUMS.txt line {lineno}: malformed entry")
            continue
        expected_hash, rel_name = parts[0].lower(), parts[1].strip()
        target = (root / rel_name).resolve()
        if not target.is_relative_to(root):
            errors.append(f"SHA256SUMS.txt line {lineno}: path traversal rejected ({rel_name})")
            continue
        if not target.is_file():
            errors.append(f"Missing evidence file: {rel_name}")
            continue
        actual_hash = hashlib.sha256(target.read_bytes()).hexdigest()
        if actual_hash != expected_hash:
            errors.append(
                f"SHA-256 mismatch for {rel_name}: expected {expected_hash[:16]}..., got {actual_hash[:16]}..."
            )
        checked_names.add(rel_name)

    if not checked_names:
        errors.append("SHA256SUMS.txt contains zero entries")
    if required_files:
        for req in required_files:
            if req not in checked_names:
                errors.append(f"Required evidence file missing from SHA256SUMS.txt: {req}")
    return len(errors) == 0, errors
