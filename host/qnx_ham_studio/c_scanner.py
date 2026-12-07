"""Static C/C++ QNX OS 8.0 HAM & Resource Manager anti-pattern scanner (`qnx-ham scan`).

Scans real QNX C/C++ source files (zero SDP required) to catch subtle QNX OS 8.0
High Availability bugs before compiling or flashing a target image.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

Severity = Literal["ERROR", "WARNING"]
MAX_SCAN_FILE_BYTES = 524_288  # 512 KiB per source file
SCAN_EXTENSIONS = {".c", ".h", ".cc", ".cpp", ".cxx", ".hpp"}
SKIP_DIRS = {".git", "build", "dist", "node_modules", "__pycache__", ".venv", "venv"}


@dataclass
class CScanFinding:
    rule_id: str
    severity: Severity
    file: str
    line: int
    title: str
    detail: str
    qnx_api_ref: str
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
            "qnx_api_ref": self.qnx_api_ref,
            "suggested_fix": self.suggested_fix,
            "snippet": self.snippet,
        }


@dataclass
class CScanReport:
    target: str
    files_scanned: int
    passed: bool
    error_count: int
    warning_count: int
    findings: list[CScanFinding] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "files_scanned": self.files_scanned,
            "passed": self.passed,
            "error_count": self.error_count,
            "warning_count": self.warning_count,
            "findings": [f.to_dict() for f in self.findings],
        }


def _strip_comments_preserve_lines(src: str) -> str:
    """Replace C/C++ comments with spaces while preserving exact newline positions."""
    out: list[str] = []
    i = 0
    n = len(src)
    in_str: str | None = None
    while i < n:
        ch = src[i]
        nxt = src[i + 1] if i + 1 < n else ""
        if in_str is not None:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(nxt)
                i += 2
                continue
            if ch == in_str:
                in_str = None
            i += 1
            continue
        if ch in ('"', "'"):
            in_str = ch
            out.append(ch)
            i += 1
            continue
        if ch == "/" and nxt == "/":
            out.append("  ")
            i += 2
            while i < n and src[i] != "\n":
                out.append(" ")
                i += 1
            continue
        if ch == "/" and nxt == "*":
            out.append("  ")
            i += 2
            while i < n:
                if src[i] == "*" and i + 1 < n and src[i + 1] == "/":
                    out.append("  ")
                    i += 2
                    break
                out.append("\n" if src[i] == "\n" else " ")
                i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _line_no(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def _snippet_at(raw_lines: list[str], line: int) -> str:
    if 1 <= line <= len(raw_lines):
        return raw_lines[line - 1].strip()[:140]
    return ""


def _split_top_level_args(arg_blob: str) -> list[str]:
    args: list[str] = []
    cur: list[str] = []
    depth = 0
    for ch in arg_blob:
        if ch in "([{":
            depth += 1
            cur.append(ch)
        elif ch in ")]}":
            depth = max(0, depth - 1)
            cur.append(ch)
        elif ch == "," and depth == 0:
            args.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
    if cur:
        args.append("".join(cur).strip())
    return args


def _eval_simple_int_expr(expr: str) -> int | None:
    """Safely evaluate simple integer constant expressions like `250 * 1000000ULL`."""
    cleaned = re.sub(r"\(\s*(?:u?int(?:32|64)_t|unsigned(?:\s+long(?:\s+long)?)?|long(?:\s+long)?)\s*\)", "", expr)
    cleaned = re.sub(r"\b(\d+)[uUlL]+\b", r"\1", cleaned)
    cleaned = cleaned.strip()
    if not cleaned or not re.fullmatch(r"[0-9\s\*\+\-\(\)]+", cleaned):
        return None
    try:
        # Restricted arithmetic evaluation: digits and +-*() only
        return int(eval(cleaned, {"__builtins__": {}}, {}))  # noqa: S307
    except Exception:
        return None


def _extract_balanced_call_args(code: str, open_paren_idx: int) -> str | None:
    depth = 0
    for i in range(open_paren_idx, len(code)):
        ch = code[i]
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return code[open_paren_idx + 1 : i]
    return None


def _extract_main_body(code: str) -> tuple[str, int] | None:
    m = re.search(r"\bint\s+main\s*\([^)]*\)\s*\{", code)
    if not m:
        return None
    brace_start = m.end() - 1
    depth = 0
    for i in range(brace_start, len(code)):
        if code[i] == "{":
            depth += 1
        elif code[i] == "}":
            depth -= 1
            if depth == 0:
                return code[brace_start : i + 1], brace_start
    return None


def scan_c_text(source_text: str, filename: str = "driver.c") -> CScanReport:
    """Scan a single C/C++ source buffer against 8 QNX OS 8.0 HAM/ResMgr rules."""
    if len(source_text.encode("utf-8", errors="ignore")) > MAX_SCAN_FILE_BYTES:
        raise ValueError(f"Source exceeds {MAX_SCAN_FILE_BYTES} byte limit: {filename}")

    raw_lines = source_text.splitlines()
    code = _strip_comments_preserve_lines(source_text)
    findings: list[CScanFinding] = []

    # QNXC008: Legacy QNX 7.1 libha (<ha/ha.h>, ha_open, ha_reopen, ha_attach) absent in QNX 8.0
    for m in re.finditer(r'#\s*include\s*[<"]ha/ha\.h[>"]|\b(ha_open|ha_reopen|ha_attach|ha_close)\s*\(', code):
        ln = _line_no(code, m.start())
        findings.append(
            CScanFinding(
                rule_id="QNXC008",
                severity="ERROR",
                file=filename,
                line=ln,
                title="Legacy QNX 7.1 libha API is unavailable in QNX SDP 8.0",
                detail=(
                    "QNX SDP 8.0 ships ham and libham (com.qnx.qnx800.target.os_services.ham) "
                    "without legacy QNX 7.1 libha (<ha/ha.h> / ha_open / ha_reopen)."
                ),
                qnx_api_ref="qnx_ha_client.h (qnx_ha_open / qnx_ha_reopen / qnx_ha_set_recovery_cb)",
                suggested_fix="Replace <ha/ha.h> with Apache-2.0 qnx_ha_client.h (thread-safe dup2 reopen + recovery callback).",
                snippet=_snippet_at(raw_lines, ln),
            )
        )

    # QNXC001 & QNXC003: Inspect every ham_attach_self(ename, hp, hpdl, hpdh, flags) call
    for m in re.finditer(r"\bham_attach_self\s*\(", code):
        arg_blob = _extract_balanced_call_args(code, m.end() - 1)
        if not arg_blob:
            continue
        args = _split_top_level_args(arg_blob)
        ln = _line_no(code, m.start())
        if len(args) >= 2:
            hp_val = _eval_simple_int_expr(args[1])
            if hp_val is not None and 0 < hp_val < 1_000_000_000:
                findings.append(
                    CScanFinding(
                        rule_id="QNXC001",
                        severity="ERROR",
                        file=filename,
                        line=ln,
                        title="Heartbeat period violates QNX 8.0 HAMHBEATMIN (1000 ms)",
                        detail=(
                            f"ham_attach_self() receives hp={hp_val} ns (< 1,000,000,000 ns = HAMHBEATMIN). "
                            "On QNX OS 8.0, ham_attach_self() rejects sub-second intervals with EINVAL."
                        ),
                        qnx_api_ref="<ha/ham.h> HAMHBEATMIN (1000000000UL)",
                        suggested_fix="Clamp heartbeat period to >= HAMHBEATMIN (e.g., 1000ULL * 1000000ULL).",
                        snippet=_snippet_at(raw_lines, ln),
                    )
                )
        if len(args) >= 4:
            hpdl = _eval_simple_int_expr(args[2])
            hpdh = _eval_simple_int_expr(args[3])
            if hpdl is not None and hpdh is not None and (hpdl >= hpdh or hpdh < 1):
                findings.append(
                    CScanFinding(
                        rule_id="QNXC003",
                        severity="ERROR",
                        file=filename,
                        line=ln,
                        title="Heartbeat low_missed (hpdl) >= high_missed (hpdh)",
                        detail=(
                            f"ham_attach_self() specifies hpdl={hpdl}, hpdh={hpdh}. "
                            "hpdl must be strictly less than hpdh so low-severity warning precedes high-severity kill."
                        ),
                        qnx_api_ref="ham_attach_self(ename, hp, hpdl, hpdh, flags)",
                        suggested_fix="Set hpdl=1 and hpdh=2 (or higher) with hpdl < hpdh.",
                        snippet=_snippet_at(raw_lines, ln),
                    )
                )

    # QNXC002: Synchronous ham_attach_self() in main() BEFORE dispatch_block() paired with ham_action_waitfor()
    main_info = _extract_main_body(code)
    if main_info and "resmgr_attach" in code and "ham_action_waitfor" in code:
        main_body, main_off = main_info
        m_attach = re.search(r"\bham_attach_self\s*\(", main_body)
        m_dispatch = re.search(r"\bdispatch_block\s*\(", main_body)
        if m_attach and m_dispatch and m_attach.start() < m_dispatch.start():
            ln = _line_no(code, main_off + m_attach.start())
            findings.append(
                CScanFinding(
                    rule_id="QNXC002",
                    severity="ERROR",
                    file=filename,
                    line=ln,
                    title="_IO_STAT vs. EEXIST circular deadlock risk on ham_action_waitfor()",
                    detail=(
                        "Calling ham_attach_self() synchronously in main() before entering dispatch_block() "
                        "deadlocks restarts when HAM executes ham_action_waitfor('/dev/...'): HAM probes "
                        "_IO_STAT before clearing the prior entity while ham_attach_self() returns EEXIST."
                    ),
                    qnx_api_ref="dispatch_block() + pthread_create() + ham_attach_self() + ham_action_waitfor()",
                    suggested_fix="Enter dispatch_block() on main thread immediately and call ham_attach_self() with EEXIST retry from a worker thread.",
                    snippet=_snippet_at(raw_lines, ln),
                )
            )

    # QNXC004: CONDDEATH without CONDHBEATMISSEDHIGH deadlock monitoring
    m_death = re.search(r"\bCONDDEATH\b", code)
    if m_death and "CONDHBEATMISSEDHIGH" not in code:
        ln = _line_no(code, m_death.start())
        findings.append(
            CScanFinding(
                rule_id="QNXC004",
                severity="WARNING",
                file=filename,
                line=ln,
                title="CONDDEATH configured without CONDHBEATMISSEDHIGH deadlock recovery",
                detail=(
                    "Monitoring only CONDDEATH misses frozen or deadlocked Resource Managers that stay "
                    "alive in /proc without exiting."
                ),
                qnx_api_ref="ham_condition(ehdl, CONDHBEATMISSEDHIGH, ...) + ham_heartbeat()",
                suggested_fix="Attach CONDHBEATMISSEDHIGH with ham_heartbeat() in a worker thread.",
                snippet=_snippet_at(raw_lines, ln),
            )
        )

    # QNXC005: CONDHBEATMISSEDHIGH without ham_action_notify_signal(..., SIGKILL, ...)
    m_hb_high = re.search(r"\bCONDHBEATMISSEDHIGH\b", code)
    if m_hb_high:
        has_sigkill_notify = bool(
            re.search(r"\bham_action_notify_signal\s*\([^;]*\bSIGKILL\b", code, re.DOTALL)
        )
        if not has_sigkill_notify:
            ln = _line_no(code, m_hb_high.start())
            findings.append(
                CScanFinding(
                    rule_id="QNXC005",
                    severity="ERROR",
                    file=filename,
                    line=ln,
                    title="CONDHBEATMISSEDHIGH lacks ham_action_notify_signal(SIGKILL)",
                    detail=(
                        "A deadlocked process remains alive in /proc, so CONDHBEATMISSEDHIGH will not "
                        "replace it unless HAM terminates the frozen PID with SIGKILL to fire CONDDEATH."
                    ),
                    qnx_api_ref="ham_action_notify_signal(c_hb, ..., getpid(), SIGKILL, ...)",
                    suggested_fix="Attach ham_action_notify_signal(..., getpid(), SIGKILL, 0, 0, 0) to CONDHBEATMISSEDHIGH.",
                    snippet=_snippet_at(raw_lines, ln),
                )
            )

    # QNXC006: ham_action_restart without waitfor or fail_execute
    m_restart = re.search(r"\bham_action_restart\s*\(", code)
    if m_restart and ("ham_action_waitfor" not in code or "ham_action_fail_execute" not in code):
        ln = _line_no(code, m_restart.start())
        missing = []
        if "ham_action_waitfor" not in code:
            missing.append("ham_action_waitfor()")
        if "ham_action_fail_execute" not in code:
            missing.append("ham_action_fail_execute()")
        findings.append(
            CScanFinding(
                rule_id="QNXC006",
                severity="WARNING",
                file=filename,
                line=ln,
                title=f"ham_action_restart() missing {' and '.join(missing)}",
                detail=(
                    "Restarting a Resource Manager without ham_action_waitfor() races client reopens, "
                    "and omitting ham_action_fail_execute() leaves no failsafe if binary spawn fails."
                ),
                qnx_api_ref="ham_action_waitfor() + ham_action_fail_execute()",
                suggested_fix="Pair ham_action_restart() with ham_action_waitfor('/dev/...', 5000, 0) and ham_action_fail_execute().",
                snippet=_snippet_at(raw_lines, ln),
            )
        )

    # QNXC007: Plain client open("/dev/...") + devctl/read without dup2 / qnx_ha_* recovery
    is_server_or_agent = ("resmgr_attach" in code) or ("DCMD_PROC_INFO" in code)
    m_dev_open = re.search(r'\bopen\s*\(\s*"/dev/[^"]+"', code)
    if (
        not is_server_or_agent
        and m_dev_open
        and re.search(r"\b(devctl|read|MsgSend)\s*\(", code)
        and "dup2" not in code
        and "qnx_ha_open" not in code
        and "qnx_ha_reopen" not in code
    ):
        ln = _line_no(code, m_dev_open.start())
        findings.append(
            CScanFinding(
                rule_id="QNXC007",
                severity="WARNING",
                file=filename,
                line=ln,
                title="Client opens /dev/* without FD-preserving dup2 / qnx_ha_client.h recovery",
                detail=(
                    "When HAM restarts the backing QNX Resource Manager, plain POSIX file descriptors "
                    "return EBADF/ESRCH and terminate the client loop."
                ),
                qnx_api_ref="qnx_ha_client.h (qnx_ha_open / qnx_ha_devctl / dup2)",
                suggested_fix="Include qnx_ha_client.h and use qnx_ha_open() + qnx_ha_devctl()/qnx_ha_read() with a recovery callback.",
                snippet=_snippet_at(raw_lines, ln),
            )
        )

    errors = sum(1 for f in findings if f.severity == "ERROR")
    warnings = sum(1 for f in findings if f.severity == "WARNING")
    return CScanReport(
        target=filename,
        files_scanned=1,
        passed=(errors == 0),
        error_count=errors,
        warning_count=warnings,
        findings=findings,
    )


def scan_c_path(path: str | Path) -> CScanReport:
    """Scan a C/C++ file or directory tree recursively for QNX 8.0 HAM anti-patterns."""
    target = Path(path).resolve()
    if not target.exists():
        raise FileNotFoundError(f"Scan path does not exist: {target}")

    files: list[Path] = []
    if target.is_file():
        files = [target]
    else:
        for p in sorted(target.rglob("*")):
            if any(part in SKIP_DIRS for part in p.parts):
                continue
            if p.is_file() and p.suffix.lower() in SCAN_EXTENSIONS:
                files.append(p)

    all_findings: list[CScanFinding] = []
    scanned = 0
    for fpath in files:
        if fpath.stat().st_size > MAX_SCAN_FILE_BYTES:
            continue
        rel = fpath.name if target.is_file() else fpath.relative_to(target).as_posix()
        rep = scan_c_text(fpath.read_text(encoding="utf-8", errors="replace"), filename=rel)
        all_findings.extend(rep.findings)
        scanned += 1

    errors = sum(1 for f in all_findings if f.severity == "ERROR")
    warnings = sum(1 for f in all_findings if f.severity == "WARNING")
    return CScanReport(
        target=str(path),
        files_scanned=scanned,
        passed=(errors == 0),
        error_count=errors,
        warning_count=warnings,
        findings=all_findings,
    )
