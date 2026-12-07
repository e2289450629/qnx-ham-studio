"""Static QNX OS 8.0 IFS / mkqnximage snippet checker (`qnx-ham check-image`).

Validates `mkqnximage` `system_files.custom` snippets and `.build` IFS buildfiles
for QNX OS 8.0 High Availability Manager (HAM) runtime readiness before building
or flashing an image, stripping inline comments and separating `[+script]` blocks
from file-packaging entries.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

Severity = Literal["ERROR", "WARNING"]
MAX_IMAGE_FILE_BYTES = 262_144  # 256 KiB


@dataclass
class ImageCheckFinding:
    rule_id: str
    severity: Severity
    file: str
    line: int
    title: str
    detail: str
    qnx_ref: str
    suggested_fix: str
    snippet: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "file": self.file,
            "line": self.line,
            "title": self.title,
            "detail": self.detail,
            "qnx_ref": self.qnx_ref,
            "suggested_fix": self.suggested_fix,
            "snippet": self.snippet,
        }


@dataclass
class ImageCheckReport:
    target: str
    passed: bool
    error_count: int
    warning_count: int
    findings: list[ImageCheckFinding] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "passed": self.passed,
            "error_count": self.error_count,
            "warning_count": self.warning_count,
            "findings": [f.to_dict() for f in self.findings],
        }


def _strip_inline_comment(line: str) -> str:
    """Remove unquoted `# ...` comments from mkifs / system_files.custom lines."""
    in_q: str | None = None
    for i, ch in enumerate(line):
        if in_q is not None:
            if ch == in_q:
                in_q = None
            continue
        if ch in ('"', "'"):
            in_q = ch
        elif ch == "#":
            return line[:i].strip()
    return line.strip()


def _partition_manifest_and_scripts(raw_lines: list[str]) -> tuple[list[tuple[int, str]], list[tuple[int, str]]]:
    """Separate mkifs `[+script] ... { ... }` startup blocks from file-packaging entries."""
    manifest_lines: list[tuple[int, str]] = []
    script_lines: list[tuple[int, str]] = []
    in_script = False
    brace_depth = 0

    for idx, raw in enumerate(raw_lines, start=1):
        line = _strip_inline_comment(raw)
        if not line:
            continue
        if not in_script and re.search(r"\[[^\]]*\+script[^\]]*\]", line):
            # External script syntax `[+script] .script = /opt/qnx/startup.sh` has no inline `{ ... }` block
            has_open_brace = "{" in line
            is_external_file = bool(re.search(r"=\s*[^\s{#]+", line)) and not has_open_brace
            script_lines.append((idx, line))
            if not is_external_file:
                in_script = True
                brace_depth = line.count("{") - line.count("}")
                if has_open_brace and brace_depth <= 0:
                    in_script = False
            continue
        if in_script:
            script_lines.append((idx, line))
            brace_depth += line.count("{") - line.count("}")
            if brace_depth <= 0 and "}" in line:
                in_script = False
            continue
        manifest_lines.append((idx, line))
    return manifest_lines, script_lines


def check_image_text(text: str, filename: str = "system_files.custom") -> ImageCheckReport:
    """Audit a QNX mkqnximage snippet or .build IFS file against QNXIMG001-QNXIMG006."""
    if len(text.encode("utf-8", errors="ignore")) > MAX_IMAGE_FILE_BYTES:
        raise ValueError(f"Image build/snippet exceeds {MAX_IMAGE_FILE_BYTES} byte limit: {filename}")

    manifest_lines, script_lines = _partition_manifest_and_scripts(text.splitlines())
    manifest_joined = "\n".join(line for _, line in manifest_lines)
    findings: list[ImageCheckFinding] = []

    # Partition manifest entries into non-link file entries vs [type=link] symlink entries
    file_entries: list[tuple[int, str]] = []
    link_entries: list[tuple[int, str]] = []
    active_link_attr = False
    for ln, line in manifest_lines:
        bracket_attrs = re.findall(r"\[([^\]]+)\]", line)
        if bracket_attrs:
            active_link_attr = any(re.search(r"\btype\s*=\s*link\b", a) for a in bracket_attrs)
        rest = re.sub(r"\[[^\]]+\]", "", line).strip()
        if rest:
            if active_link_attr:
                link_entries.append((ln, rest))
            else:
                file_entries.append((ln, rest))
            if bracket_attrs:
                active_link_attr = False

    file_manifest_joined = "\n".join(rest for _, rest in file_entries)

    # QNXIMG001: libham.so.2 must be packaged as an actual file (not only referenced as a symlink target!)
    has_libham_so2 = bool(
        re.search(r"(?:^|[\s=/])libham\.so\.2(?:\s|$|=)", file_manifest_joined, re.MULTILINE)
    )
    if not has_libham_so2:
        findings.append(
            ImageCheckFinding(
                rule_id="QNXIMG001",
                severity="ERROR",
                file=filename,
                line=1,
                title="Missing libham.so.2 shared library in QNX 8.0 image",
                detail=(
                    "Binaries linked with `-lham` require libham.so.2 in the IFS or /system/lib. "
                    "Without `lib/libham.so.2=usr/lib/libham.so.2`, launching any HAM Resource Manager "
                    "fails at runtime with missing shared library errors."
                ),
                qnx_ref="com.qnx.qnx800.target.os_services.ham (usr/lib/libham.so.2)",
                suggested_fix="Add `lib/libham.so.2=usr/lib/libham.so.2` to system_files.custom or .build.",
            )
        )

    # QNXIMG002: [type=link] libham.so=libham.so.2 symlink
    has_libham_link = any(
        re.search(r"(?:^|[\s/])libham\.so\s*=\s*(?:\S*/)?libham\.so\.2(?:\s|$)", rest)
        for _ln, rest in link_entries
    )
    if not has_libham_link:
        findings.append(
            ImageCheckFinding(
                rule_id="QNXIMG002",
                severity="WARNING",
                file=filename,
                line=1,
                title="Missing [type=link] libham.so -> libham.so.2 symlink",
                detail=(
                    "Tools or dynamic dlopen('libham.so') lookups expect the unversioned libham.so "
                    "symbolic link alongside libham.so.2."
                ),
                qnx_ref="mkifs / mkqnximage [type=link] directive",
                suggested_fix="Add `[type=link] lib/libham.so=libham.so.2` directly beneath lib/libham.so.2.",
            )
        )

    # QNXIMG003: /system/bin/ham (or bin/ham / usr/sbin/ham) daemon must be packaged in manifest
    has_ham_bin = bool(
        re.search(r"(?:^|[\s/])(?:s?bin/ham\s*=|usr/sbin/ham\b|(?:/system/bin/)?ham\s*=)", manifest_joined, re.MULTILINE)
        or re.search(r"^\s*ham\s*$", manifest_joined, re.MULTILINE)
    )
    if not has_ham_bin:
        findings.append(
            ImageCheckFinding(
                rule_id="QNXIMG003",
                severity="ERROR",
                file=filename,
                line=1,
                title="Missing High Availability Manager daemon (ham) in QNX 8.0 image",
                detail=(
                    "The target image does not package the `ham` daemon (`usr/sbin/ham`), so `/proc/ham` "
                    "will never mount and all ham_connect() calls will fail."
                ),
                qnx_ref="com.qnx.qnx800.target.os_services.ham (usr/sbin/ham)",
                suggested_fix="Add `bin/ham=usr/sbin/ham` to system_files.custom or .build.",
            )
        )

    # QNXIMG004: hamctrl administrative utility should be packaged in manifest
    has_hamctrl = bool(re.search(r"\bhamctrl\b", manifest_joined))
    if not has_hamctrl:
        findings.append(
            ImageCheckFinding(
                rule_id="QNXIMG004",
                severity="WARNING",
                file=filename,
                line=1,
                title="Missing hamctrl administrative utility in QNX 8.0 image",
                detail=(
                    "Without `hamctrl`, operators and shutdown scripts cannot cleanly issue `hamctrl -stop` "
                    "to avoid triggering false HAM Guardian promotions during planned maintenance."
                ),
                qnx_ref="com.qnx.qnx800.target.os_services.ham (usr/sbin/hamctrl)",
                suggested_fix="Add `bin/hamctrl=usr/sbin/hamctrl` to system_files.custom or .build.",
            )
        )

    # QNXIMG005: Startup [+script] launches HAM services without `waitfor /proc/ham` BEFORE dependent services
    if script_lines:
        ham_start_idx = -1
        waitfor_idx = -1
        first_service_after_ham_idx = -1
        for pos, (_ln, sline) in enumerate(script_lines):
            if ham_start_idx == -1 and re.match(
                r"^\s*(?:[A-Za-z_]\w*=\S+\s+)*(?:/system/bin/|/sbin/|/usr/sbin/|bin/|sbin/)?ham(?:\s|$|&)",
                sline,
            ):
                ham_start_idx = pos
                continue
            if ham_start_idx >= 0:
                if waitfor_idx == -1 and re.search(r"\bwaitfor\s+/proc/ham\b", sline):
                    waitfor_idx = pos
                elif (
                    first_service_after_ham_idx == -1
                    and sline not in ("{", "}")
                    and not sline.startswith("waitfor ")
                    and not sline.startswith("echo ")
                    and not sline.startswith("display_msg ")
                    and not sline.startswith("sleep ")
                ):
                    first_service_after_ham_idx = pos
        missing_or_late_waitfor = (
            waitfor_idx == -1
            or (first_service_after_ham_idx != -1 and waitfor_idx > first_service_after_ham_idx)
        )
        if ham_start_idx >= 0 and missing_or_late_waitfor:
            script_line, script_snip = script_lines[0]
            findings.append(
                ImageCheckFinding(
                    rule_id="QNXIMG005",
                    severity="WARNING",
                    file=filename,
                    line=script_line,
                    title="Startup script launches HAM services without `waitfor /proc/ham`",
                    detail=(
                        "Launching HAM-attached Resource Managers immediately after starting `ham &` without "
                        "a preceding `waitfor /proc/ham` creates a boot race where ham_connect() fails before /proc/ham mounts."
                    ),
                    qnx_ref="QNX IFS [+script] waitfor /proc/ham",
                    suggested_fix="Insert `waitfor /proc/ham 5` immediately after starting `ham &` and before starting Resource Managers.",
                    snippet=script_snip[:140],
                )
            )

    # QNXIMG006: Legacy QNX 7.1 libha.so referenced in QNX 8.0 image (checked on comment-stripped manifest + scripts)
    for ln, line in manifest_lines + script_lines:
        if re.search(r"\blibha\.so(?:\.\d+)?\b", line):
            findings.append(
                ImageCheckFinding(
                    rule_id="QNXIMG006",
                    severity="ERROR",
                    file=filename,
                    line=ln,
                    title="Legacy QNX 7.1 libha.so referenced in QNX OS 8.0 image build",
                    detail=(
                        "QNX SDP 8.0 does not ship legacy libha.so; referencing it breaks mkqnximage/mkifs builds."
                    ),
                    qnx_ref="qnx_ha_client.h (header-only Apache-2.0 replacement for QNX 8.0)",
                    suggested_fix="Remove libha.so from the image manifest and compile clients with header-only qnx_ha_client.h.",
                    snippet=line[:140],
                )
            )

    errors = sum(1 for f in findings if f.severity == "ERROR")
    warnings = sum(1 for f in findings if f.severity == "WARNING")
    return ImageCheckReport(
        target=filename,
        passed=(errors == 0),
        error_count=errors,
        warning_count=warnings,
        findings=findings,
    )


def check_image_path(path: str | Path) -> ImageCheckReport:
    """Load and audit a QNX mkqnximage snippet or .build IFS file from disk."""
    p = Path(path).resolve()
    if not p.is_file():
        raise FileNotFoundError(f"Image buildfile or snippet does not exist: {p}")
    if p.stat().st_size > MAX_IMAGE_FILE_BYTES:
        raise ValueError(f"Image build/snippet exceeds {MAX_IMAGE_FILE_BYTES} byte limit: {p.name}")
    cwd = Path.cwd().resolve()
    try:
        display_name = p.relative_to(cwd).as_posix()
    except ValueError:
        display_name = p.name
    return check_image_text(p.read_text(encoding="utf-8", errors="replace"), filename=display_name)
