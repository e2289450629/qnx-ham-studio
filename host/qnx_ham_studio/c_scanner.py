"""Static C/C++ QNX OS 8.0 HAM & Resource Manager anti-pattern scanner (`qnx-ham scan`).

Scans real QNX C/C++ source files (zero SDP required) against 12 QNX OS 8.0 rules
(QNXC001-QNXC012) using safe AST constant folding (zero eval()), O(N) string-masked
brace parsing, and per-argument macro analysis.
"""

from __future__ import annotations

import ast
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


def _mask_strings_preserve_lines(code: str) -> str:
    """Replace contents of string/char literals with spaces so braces/parens/commas never desync structural parsing."""
    out: list[str] = []
    i = 0
    n = len(code)
    in_str: str | None = None
    while i < n:
        ch = code[i]
        if in_str is not None:
            if ch == "\\" and i + 1 < n:
                out.append("  ")
                i += 2
                continue
            if ch == in_str:
                out.append(ch)
                in_str = None
                i += 1
                continue
            out.append("\n" if ch == "\n" else " ")
            i += 1
            continue
        if ch in ('"', "'"):
            in_str = ch
            out.append(ch)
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
    in_str: str | None = None
    i = 0
    n = len(arg_blob)
    while i < n:
        ch = arg_blob[i]
        if in_str is not None:
            cur.append(ch)
            if ch == "\\" and i + 1 < n:
                cur.append(arg_blob[i + 1])
                i += 2
                continue
            if ch == in_str:
                in_str = None
            i += 1
            continue
        if ch in ('"', "'"):
            in_str = ch
            cur.append(ch)
        elif ch in "([{":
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
        i += 1
    if cur:
        args.append("".join(cur).strip())
    return args


def _eval_simple_int_expr(expr: str) -> int | None:
    """Safely evaluate bounded integer constant expressions like `250 * 1000000ULL` via AST (zero eval(), no exponentiation)."""
    cleaned = re.sub(
        r"\(\s*(?:u?int(?:32|64)_t|unsigned(?:\s+long(?:\s+long)?)?|long(?:\s+long)?)\s*\)",
        "",
        expr,
    )
    cleaned = re.sub(r"\b(\d+)[uUlL]+\b", r"\1", cleaned).strip()
    if not cleaned or len(cleaned) > 128 or "**" in cleaned:
        return None
    if not re.fullmatch(r"[0-9\s\*\+\-\(\)]+", cleaned):
        return None
    try:
        tree = ast.parse(cleaned, mode="eval")
    except SyntaxError:
        return None

    nodes = 0
    max_abs = 10**18

    def _walk(node: ast.AST) -> int:
        nonlocal nodes
        nodes += 1
        if nodes > 64:
            raise ValueError("Expression too complex")
        if isinstance(node, ast.Expression):
            return _walk(node.body)
        if isinstance(node, ast.Constant) and isinstance(node.value, int) and not isinstance(node.value, bool):
            if abs(node.value) > max_abs:
                raise ValueError("Constant out of range")
            return int(node.value)
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.UAdd, ast.USub)):
            v = _walk(node.operand)
            return v if isinstance(node.op, ast.UAdd) else -v
        if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Sub, ast.Mult)):
            left = _walk(node.left)
            right = _walk(node.right)
            if isinstance(node.op, ast.Add):
                res = left + right
            elif isinstance(node.op, ast.Sub):
                res = left - right
            else:
                res = left * right
            if abs(res) > max_abs:
                raise ValueError("Result out of range")
            return res
        raise ValueError("Unsupported AST node")

    try:
        return _walk(tree)
    except Exception:
        return None


def _extract_balanced_call_args(code: str, open_paren_idx: int) -> str | None:
    depth = 0
    in_str: str | None = None
    i = open_paren_idx
    n = len(code)
    while i < n:
        ch = code[i]
        if in_str is not None:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == in_str:
                in_str = None
            i += 1
            continue
        if ch in ('"', "'"):
            in_str = ch
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return code[open_paren_idx + 1 : i]
        i += 1
    return None


def _extract_c_functions(masked_code: str) -> list[tuple[str, str, str, int]]:
    """Extract top-level C function definitions in a single O(N) pass over string-masked code."""
    results: list[tuple[str, str, str, int]] = []
    skip = {"if", "for", "while", "switch", "else", "do", "sizeof", "return"}
    n = len(masked_code)
    depth = 0
    # Pre-scan top-level brace spans in O(N)
    i = 0
    while i < n:
        ch = masked_code[i]
        if ch == "{":
            if depth == 0:
                # Look backward (bounded window) for `fname(params)` immediately before `{`
                lookback_start = max(0, i - 320)
                prefix = masked_code[lookback_start:i]
                m = re.search(r"\b([A-Za-z_]\w*)\s*\(([^;{}]*)\)\s*\Z", prefix)
                brace_start = i
                depth = 1
                j = i + 1
                while j < n and depth > 0:
                    if masked_code[j] == "{":
                        depth += 1
                    elif masked_code[j] == "}":
                        depth -= 1
                    j += 1
                if m and m.group(1) not in skip:
                    results.append((m.group(1), m.group(2), masked_code[brace_start:j], brace_start))
                i = j
                continue
            depth += 1
        elif ch == "}":
            depth = max(0, depth - 1)
        i += 1
    return results


def _has_deny_spawn_ability(masked_body: str) -> int | None:
    """Return earliest offset in masked_body where a procmgr_ability() arg combines PROCMGR_AOP_DENY and PROCMGR_AID_SPAWN."""
    for m in re.finditer(r"\bprocmgr_ability\s*\(", masked_body):
        arg_blob = _extract_balanced_call_args(masked_body, m.end() - 1)
        if not arg_blob:
            continue
        for arg in _split_top_level_args(arg_blob):
            if re.search(r"\bPROCMGR_AOP_DENY\b", arg) and re.search(r"\bPROCMGR_AID_SPAWN\b", arg):
                return m.start()
    return None


def scan_c_text(source_text: str, filename: str = "driver.c") -> CScanReport:
    """Scan a single C/C++ source buffer against 12 QNX OS 8.0 HAM/ResMgr rules (QNXC001-QNXC012)."""
    if len(source_text.encode("utf-8", errors="ignore")) > MAX_SCAN_FILE_BYTES:
        raise ValueError(f"Source exceeds {MAX_SCAN_FILE_BYTES} byte limit: {filename}")

    raw_lines = source_text.splitlines()
    code = _strip_comments_preserve_lines(source_text)
    masked = _mask_strings_preserve_lines(code)
    findings: list[CScanFinding] = []
    funcs = _extract_c_functions(masked)

    # QNXC008: Legacy QNX 7.1 libha (<ha/ha.h>, ha_open, ha_reopen, ha_attach) absent in QNX 8.0
    # Match #include on comment-stripped code, and function calls on string-masked code (avoids string-literal false positives)
    libha_matches: list[int] = [
        m.start() for m in re.finditer(r'#\s*include\s*[<"]ha/ha\.h[>"]', code)
    ] + [
        m.start() for m in re.finditer(r"\b(ha_open|ha_reopen|ha_attach|ha_close)\s*\(", masked)
    ]
    for pos in sorted(libha_matches):
        ln = _line_no(code, pos)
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
    for m in re.finditer(r"\bham_attach_self\s*\(", masked):
        arg_blob = _extract_balanced_call_args(code, m.end() - 1)
        if not arg_blob:
            continue
        args = _split_top_level_args(arg_blob)
        ln = _line_no(code, m.start())
        hp_val: int | None = None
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
        # Skip hpdl/hpdh ordering check when heartbeats are explicitly disabled (hp == 0)
        if len(args) >= 4 and hp_val != 0:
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
    main_fn = next((f for f in funcs if f[0] == "main"), None)
    if main_fn and "resmgr_attach" in masked and "ham_action_waitfor" in masked:
        _, _, main_body, main_off = main_fn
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

    # QNXC004: Self-attaching CONDDEATH without CONDHBEATMISSEDHIGH deadlock monitoring
    m_death = re.search(r"\bCONDDEATH\b", masked)
    is_external_supervisor = ("ham_attach(" in masked or "ham_entity(" in masked) and "ham_attach_self" not in masked
    if m_death and not is_external_supervisor and "CONDHBEATMISSEDHIGH" not in masked:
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
    m_hb_high = re.search(r"\bCONDHBEATMISSEDHIGH\b", masked)
    if m_hb_high:
        has_sigkill_notify = False
        for sm in re.finditer(r"\bham_action_notify_signal\s*\(", masked):
            sargs = _extract_balanced_call_args(masked, sm.end() - 1)
            if sargs and re.search(r"\bSIGKILL\b", sargs):
                has_sigkill_notify = True
                break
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

    # QNXC006: ham_action_restart without waitfor (when /dev/ mount exists) or fail_execute
    m_restart = re.search(r"\bham_action_restart\s*\(", masked)
    has_dev_mount = bool(re.search(r'"/dev/[^"]+"', code)) or ("resmgr_attach" in masked)
    if m_restart:
        missing = []
        if has_dev_mount and "ham_action_waitfor" not in masked:
            missing.append("ham_action_waitfor()")
        if "ham_action_fail_execute" not in masked:
            missing.append("ham_action_fail_execute()")
        if missing:
            ln = _line_no(code, m_restart.start())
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
    is_server_or_agent = ("resmgr_attach" in masked) or ("DCMD_PROC_INFO" in masked)
    m_dev_open = re.search(r'\bopen\s*\(\s*"/dev/[^"]+"', code)
    if (
        not is_server_or_agent
        and m_dev_open
        and re.search(r"\b(devctl|read|MsgSend)\s*\(", masked)
        and "dup2" not in masked
        and "qnx_ha_open" not in masked
        and "qnx_ha_reopen" not in masked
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

    # QNXC009: io_read / io_devctl passes a non-static local stack buffer to _RESMGR_PTR()
    # Non-overlapping quantifier tokens guarantee strictly O(N) matching (zero ReDoS backtracking)
    _LOCAL_DECL_RE = re.compile(
        r"(?:^|[;{}])[ \t\r\n]*(?P<qual>(?:(?:static|extern|const|volatile)[ \t\r\n]+)*)"
        r"(?:(?:unsigned|signed)[ \t]+)?(?:char|short|int|long|double|float|uint8_t|int8_t|uint16_t|int16_t|uint32_t|int32_t|uint64_t|int64_t|struct[ \t]+[A-Za-z_]\w*|[A-Za-z_]\w*_t)[ \t]+"
        r"([A-Za-z_]\w*)[ \t]*(?:\[[^\]]*\]|;|=)",
        re.MULTILINE,
    )
    for fn_name, fn_params, fn_body, fn_off in funcs:
        if not any(tok in fn_params for tok in ("resmgr_context_t", "io_read_t", "io_devctl_t")):
            continue
        local_stack_vars: set[str] = set()
        for dm in _LOCAL_DECL_RE.finditer(fn_body):
            qual = dm.group("qual") or ""
            if re.search(r"\b(?:static|extern)\b", qual):
                continue
            vname = dm.group(2)
            if vname not in ("msg", "ctp", "ocb", "iocb"):
                local_stack_vars.add(vname)
        if not local_stack_vars:
            continue
        for pm in re.finditer(r"\b_RESMGR_PTR\s*\(", fn_body):
            arg_blob = _extract_balanced_call_args(fn_body, pm.end() - 1)
            if not arg_blob:
                continue
            args = _split_top_level_args(arg_blob)
            if len(args) < 2:
                continue
            ptr_arg = args[1].strip()
            if "msg->" in ptr_arg or "msg." in ptr_arg:
                continue
            m_var = re.match(r"^(?:\([^)]+\)\s*)*&?\s*([A-Za-z_]\w*)\b", ptr_arg)
            if m_var and m_var.group(1) in local_stack_vars:
                ln = _line_no(code, fn_off + pm.start())
                findings.append(
                    CScanFinding(
                        rule_id="QNXC009",
                        severity="ERROR",
                        file=filename,
                        line=ln,
                        title=f"_RESMGR_PTR() returns dangling local stack buffer '{m_var.group(1)}' in {fn_name}()",
                        detail=(
                            f"Handler '{fn_name}' passes local stack variable '{m_var.group(1)}' to _RESMGR_PTR(). "
                            "The QNX Resource Manager library reads the IOV AFTER the handler returns, when the "
                            "stack frame has already been popped."
                        ),
                        qnx_api_ref="MsgReply(ctp->rcvid, nbytes, buf, nbytes) + return _RESMGR_NOREPLY",
                        suggested_fix="Reply directly via MsgReply() while the stack buffer is live and return _RESMGR_NOREPLY, or copy into msg->o.",
                        snippet=_snippet_at(raw_lines, ln),
                    )
                )

    # QNXC010: Calling ham_action_restart() AFTER procmgr_ability(PROCMGR_AOP_DENY | PROCMGR_AID_SPAWN)
    # Single linear pass to index function call sites (eliminates O(F^2) dynamic regex compilation)
    _CALL_RE = re.compile(r"\b([A-Za-z_]\w*)\s*\(")
    fn_calls: list[dict[str, list[int]]] = []
    fn_deny_pos: list[int | None] = []
    deny_funcs: set[str] = set()
    restart_funcs: set[str] = set()
    for fn_name, _params, fn_body, _off in funcs:
        calls_map: dict[str, list[int]] = {}
        for cm in _CALL_RE.finditer(fn_body):
            calls_map.setdefault(cm.group(1), []).append(cm.start())
        fn_calls.append(calls_map)
        dpos = _has_deny_spawn_ability(fn_body)
        fn_deny_pos.append(dpos)
        if dpos is not None:
            deny_funcs.add(fn_name)
        if "ham_action_restart" in calls_map:
            restart_funcs.add(fn_name)
    for (fn_name, _params, _body, _off), calls_map in zip(funcs, fn_calls):
        callees = set(calls_map.keys()) - {fn_name}
        if callees & restart_funcs:
            restart_funcs.add(fn_name)
        if callees & deny_funcs:
            deny_funcs.add(fn_name)

    for (fn_name, _params, _body, fn_off), calls_map, deny_pos in zip(funcs, fn_calls, fn_deny_pos):
        # Compute earliest spawn-denial site inside fn_name (either direct procmgr_ability or helper call)
        deny_call_pos: int | None = deny_pos
        for df in deny_funcs:
            if df != fn_name and df in calls_map:
                first_pos = calls_map[df][0]
                if deny_call_pos is None or first_pos < deny_call_pos:
                    deny_call_pos = first_pos
        if deny_call_pos is not None:
            for rpos in calls_map.get("ham_action_restart", ()):
                if deny_call_pos < rpos:
                    ln = _line_no(code, fn_off + rpos)
                    findings.append(
                        CScanFinding(
                            rule_id="QNXC010",
                            severity="ERROR",
                            file=filename,
                            line=ln,
                            title="ham_action_restart() called after denying PROCMGR_AID_SPAWN",
                            detail=(
                                "Dropping PROCMGR_AID_SPAWN via procmgr_ability() before registering ham_action_restart() "
                                "causes HAM restart action registration to fail on QNX OS 8.0."
                            ),
                            qnx_api_ref="procmgr_ability(PROCMGR_AOP_DENY | PROCMGR_AID_SPAWN) + ham_action_restart()",
                            suggested_fix="Register all HAM restart actions first, then drop PROCMGR_AID_SPAWN afterward (use ham_condition_handle() for later pulse updates).",
                            snippet=_snippet_at(raw_lines, ln),
                        )
                    )
                    break
            for rf in restart_funcs:
                if rf == fn_name or rf not in calls_map:
                    continue
                for rpos in calls_map[rf]:
                    if deny_call_pos < rpos:
                        ln = _line_no(code, fn_off + rpos)
                        findings.append(
                            CScanFinding(
                                rule_id="QNXC010",
                                severity="ERROR",
                                file=filename,
                                line=ln,
                                title=f"{rf}() registers ham_action_restart() after PROCMGR_AID_SPAWN was denied",
                                detail=(
                                    f"In {fn_name}(), PROCMGR_AID_SPAWN is denied before calling {rf}(). "
                                    "On QNX OS 8.0, ham_action_restart() must be registered before dropping spawn ability."
                                ),
                                qnx_api_ref="procmgr_ability(PROCMGR_AOP_DENY | PROCMGR_AID_SPAWN) + ham_action_restart()",
                                suggested_fix="Move procmgr_ability(PROCMGR_AOP_DENY | PROCMGR_AID_SPAWN) strictly after HAM condition registration.",
                                snippet=_snippet_at(raw_lines, ln),
                            )
                        )
                        break

    # QNXC011: Hardcoded Linux /proc/<pid>/fd path (does not exist on QNX OS 8.0)
    for m in re.finditer(r'"[^"]*/proc/(?:%[0-9A-Za-z.+-]*|self|\d+)/fd(?:/[^"]*)?"', code):
        ln = _line_no(code, m.start())
        findings.append(
            CScanFinding(
                rule_id="QNXC011",
                severity="ERROR",
                file=filename,
                line=ln,
                title="Linux /proc/<pid>/fd path does not exist on QNX OS 8.0",
                detail=(
                    "QNX OS 8.0 procnto exposes /proc/<pid>/as and /proc/<pid>/exefile, not Linux /proc/<pid>/fd. "
                    "Inspecting open file descriptors via /proc/<pid>/fd silently fails on QNX."
                ),
                qnx_api_ref="<sys/neutrino.h> ConnectServerInfo(pid, coid, &sinfo)",
                suggested_fix="Enumerate open connections/FDs using ConnectServerInfo(pid, coid, &sinfo) until _NTO_SIDE_CHANNEL.",
                snippet=_snippet_at(raw_lines, ln),
            )
        )

    # QNXC012: ChannelCreate(_NTO_CHF_PRIVATE) blocks cross-process HAM ham_action_notify_pulse() delivery
    has_pulse_context = any(
        tok in code for tok in ("ham_action_notify_pulse", "MsgReceivePulse", "SUBSCRIBE_PULSE")
    )
    has_ham_header = "ha/ham.h" in code
    if has_pulse_context or has_ham_header:
        q12_sev = "ERROR" if has_pulse_context else "WARNING"
        for m in re.finditer(r"\bChannelCreate(?:_r)?\s*\(", masked):
            arg_blob = _extract_balanced_call_args(masked, m.end() - 1)
            if arg_blob and re.search(r"\b_NTO_CHF_PRIVATE\b", arg_blob):
                ln = _line_no(code, m.start())
                findings.append(
                    CScanFinding(
                        rule_id="QNXC012",
                        severity=q12_sev,
                        file=filename,
                        line=ln,
                        title="ChannelCreate(_NTO_CHF_PRIVATE) blocks HAM ham_action_notify_pulse() delivery",
                        detail=(
                            "_NTO_CHF_PRIVATE restricts channel connections to the creating process, preventing "
                            "/system/bin/ham from attaching and delivering microkernel recovery pulses."
                        ),
                        qnx_api_ref="ChannelCreate(0) + ham_action_notify_pulse() + MsgReceivePulse()",
                        suggested_fix="Create a public microkernel channel with ChannelCreate(0) if HAM delivers pulses to this channel.",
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
        if target.stat().st_size > MAX_SCAN_FILE_BYTES:
            raise ValueError(f"Source exceeds {MAX_SCAN_FILE_BYTES} byte limit: {target.name}")
        files = [target]
    else:
        for p in sorted(target.rglob("*")):
            rel_parts = p.relative_to(target).parts
            if any(part in SKIP_DIRS for part in rel_parts[:-1]):
                continue
            if p.is_file() and p.suffix.lower() in SCAN_EXTENSIONS:
                files.append(p)

    cwd = Path.cwd().resolve()
    all_findings: list[CScanFinding] = []
    scanned = 0
    for fpath in files:
        if fpath.stat().st_size > MAX_SCAN_FILE_BYTES:
            continue
        try:
            rel = fpath.relative_to(cwd).as_posix()
        except ValueError:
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
