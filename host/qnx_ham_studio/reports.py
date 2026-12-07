"""CI-ready JUnit XML, Markdown audit report, and SHA-256 evidence manifest generators."""

from __future__ import annotations

import hashlib
import json
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .auditor import AuditReport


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


def verify_sha256_manifest(directory: str | Path) -> tuple[bool, list[str]]:
    """Verify every file recorded in SHA256SUMS.txt against its current SHA-256 digest."""
    root = Path(directory).resolve()
    manifest_path = root / "SHA256SUMS.txt"
    if not manifest_path.exists():
        return False, ["SHA256SUMS.txt is missing"]

    errors: list[str] = []
    checked = 0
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
        checked += 1

    if checked == 0:
        errors.append("SHA256SUMS.txt contains zero entries")
    return len(errors) == 0, errors
