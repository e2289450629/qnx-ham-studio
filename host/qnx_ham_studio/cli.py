"""Command-line interface for QNX-HAM Studio (`qnx-ham`)."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from .ai_advisor import explain_audit_report, synthesize_topology_from_prompt
from .auditor import audit_topology
from .c_scanner import scan_c_path
from .codegen import write_scaffold
from .ham_inspector import ham_tree_to_topology_yaml
from .image_checker import check_image_path
from .mcp_server import serve_stdio
from .reports import (
    audit_to_junit_xml,
    audit_to_sarif,
    c_scan_to_junit_xml,
    c_scan_to_sarif,
    image_check_to_junit_xml,
    image_check_to_sarif,
    proof_to_junit_xml,
    proof_to_markdown,
    verify_sha256_manifest,
    write_sha256_manifest,
)
from .schema import load_topology
from .static_demo import export_static_demo
from .verifier import run_full_proof_suite


def _write_text_safe(out_path: str | Path, text: str) -> Path:
    p = Path(out_path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8", newline="\n")
    return p


def _evidence_claims_pass(summary: dict) -> tuple[bool, list[str]]:
    reasons: list[str] = []
    total = int(summary.get("total_trials", 0) or 0)
    passed = int(summary.get("total_managed_passed", 0) or 0)
    base_fail = int(summary.get("total_baseline_failed", 0) or 0)
    crashes = int(summary.get("total_client_crashes", 0) or 0)
    leaks = int(summary.get("total_orphan_leaks", 0) or 0)
    if total <= 0:
        reasons.append("total_trials must be > 0")
    if passed != total:
        reasons.append(f"managed_passed={passed} != total_trials={total}")
    if base_fail != total:
        reasons.append(f"baseline_failed={base_fail} != total_trials={total}")
    if crashes != 0:
        reasons.append(f"client_crashes={crashes} != 0")
    if leaks != 0:
        reasons.append(f"orphan_leaks={leaks} != 0")
    sec_checks = summary.get("security_checks")
    if isinstance(sec_checks, dict) and sec_checks:
        failed_checks = [k for k, v in sec_checks.items() if not bool(v)]
        if failed_checks:
            reasons.append(f"failed security_checks: {', '.join(failed_checks)}")
    return len(reasons) == 0, reasons


def cmd_audit(args: argparse.Namespace) -> int:
    path = Path(args.topology)
    if not path.is_file():
        print(f"Error: topology file not found: {path}", file=sys.stderr)
        return 2
    spec = load_topology(path)
    raw = path.read_text(encoding="utf-8")
    report = audit_topology(spec, raw)

    try:
        artifact_uri = path.resolve().relative_to(Path.cwd().resolve()).as_posix()
    except ValueError:
        artifact_uri = path.as_posix()

    if args.junit:
        _write_text_safe(args.junit, audit_to_junit_xml(report))
    if args.sarif:
        _write_text_safe(args.sarif, audit_to_sarif(report, artifact_uri=artifact_uri))
    if args.write_repaired:
        _write_text_safe(args.write_repaired, report.repaired_yaml)

    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        status = "PASS" if report.passed else "FAIL"
        print(
            f"[{status}] topology={report.topology_name} "
            f"errors={report.error_count} warnings={report.warning_count}"
        )
        for f in report.findings:
            print(f"  - [{f.severity}] {f.rule_id} @ {f.path}: {f.title}")
            print(f"      QNX API: {f.qnx_api_ref}")
            print(f"      Fix:     {f.suggested_fix}")
        if args.diff and report.unified_diff:
            print("\n--- Suggested Repair Patch ---")
            print(report.unified_diff)
        advice = explain_audit_report(report)
        print(f"\nVerdict: {advice['verdict']} | {advice['headline']}")

    if not report.passed:
        return 1
    if args.strict and report.warning_count > 0:
        return 1
    return 0


def cmd_generate(args: argparse.Namespace) -> int:
    path = Path(args.topology)
    if not path.is_file():
        print(f"Error: topology file not found: {path}", file=sys.stderr)
        return 2
    try:
        spec = load_topology(path)
        written = write_scaffold(spec, args.out)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps({k: str(v) for k, v in written.items()}, indent=2))
    else:
        print(f"Generated hardened QNX 8.0 C11 HAM/HA-reopen scaffold in {Path(args.out).resolve()}:")
        for name, fpath in written.items():
            print(f"  - {name} ({fpath.stat().st_size} bytes)")
    return 0


def cmd_synthesize(args: argparse.Namespace) -> int:
    res = synthesize_topology_from_prompt(args.prompt)
    if args.out:
        _write_text_safe(args.out, res["yaml"])
    if args.json:
        print(json.dumps(res, indent=2))
    else:
        print(f"[{res['mode']}] {res['summary']}")
        if args.out:
            print(f"Saved topology to {args.out}")
        else:
            print("\n" + res["yaml"])
    return 0


def cmd_check_evidence(args: argparse.Namespace) -> int:
    evidence_dir = Path(args.evidence_dir)
    summary_path = evidence_dir / "proof_summary.json"
    if not summary_path.exists():
        print(f"Error: {summary_path} not found.", file=sys.stderr)
        return 2
    try:
        summary = json.loads(summary_path.read_text(encoding="utf-8"))
    except Exception as exc:
        print(f"Error parsing {summary_path}: {exc}", file=sys.stderr)
        return 1
    if args.junit:
        _write_text_safe(args.junit, proof_to_junit_xml(summary))
    if args.markdown:
        _write_text_safe(args.markdown, proof_to_markdown(summary))
    if args.manifest:
        write_sha256_manifest(evidence_dir)

    sha_ok = True
    sha_errors: list[str] = []
    if args.skip_sha256:
        sha_label = "SKIPPED"
    else:
        sha_ok, sha_errors = verify_sha256_manifest(evidence_dir, required_files=("proof_summary.json",))
        sha_label = "OK" if sha_ok else "FAILED"

    passed = summary.get("total_managed_passed", 0)
    total = summary.get("total_trials", 0)
    baseline_failed = summary.get("total_baseline_failed", 0)
    claims_ok, claim_errors = _evidence_claims_pass(summary)
    print(
        f"Evidence Check: managed={passed}/{total} passed, "
        f"unguarded_baseline_failures={baseline_failed}/{total}, "
        f"sha256={sha_label}"
    )
    if not sha_ok:
        for err in sha_errors:
            print(f"  [SHA256 ERROR] {err}", file=sys.stderr)
    if not claims_ok:
        for err in claim_errors:
            print(f"  [EVIDENCE ERROR] {err}", file=sys.stderr)
    return 0 if (claims_ok and sha_ok) else 1


def cmd_run_proof(args: argparse.Namespace) -> int:
    if args.trials < 1:
        print("Error: --trials must be >= 1.", file=sys.stderr)
        return 2
    from .qemu_bridge import QemuConfig, default_qemu_binary

    cfg = QemuConfig(
        qemu_binary=args.qemu_bin or default_qemu_binary(),
        vm_dir=args.vm_dir,
        serial_port=args.serial_port,
        agent_port=args.agent_port,
        agent_token=args.agent_token or os.environ.get("QNX_HAM_AGENT_TOKEN", "").strip(),
    )
    summary = run_full_proof_suite(
        out_dir=args.out,
        trials_per_scenario=args.trials,
        qemu_cfg=cfg,
    )
    passed = summary["total_managed_passed"]
    total = summary["total_trials"]
    base_fail = summary["total_baseline_failed"]
    claims_ok, claim_errors = _evidence_claims_pass(summary)
    print(
        f"Live QNX 8.0 Proof Suite Complete: managed={passed}/{total} passed, "
        f"unguarded_baseline_failures={base_fail}/{total}, "
        f"client_crashes={summary['total_client_crashes']}, "
        f"orphan_leaks={summary['total_orphan_leaks']}"
    )
    if not claims_ok:
        for err in claim_errors:
            print(f"  [EVIDENCE ERROR] {err}", file=sys.stderr)
    return 0 if claims_ok else 1


def cmd_serve(args: argparse.Namespace) -> int:
    import uvicorn

    from .server import create_app

    api_token = (args.api_token or os.environ.get("QNX_HAM_API_TOKEN", "")).strip()
    if args.host not in ("127.0.0.1", "localhost", "::1") and not api_token:
        print(
            "Error: Binding to a non-loopback address requires --api-token or QNX_HAM_API_TOKEN.",
            file=sys.stderr,
        )
        return 2

    app = create_app(
        repo_root=Path(args.repo_root).resolve(),
        mode=args.mode,
        qemu_host=args.qemu_host,
        qemu_port=args.qemu_port,
        agent_token=args.agent_token or os.environ.get("QNX_HAM_AGENT_TOKEN", "").strip(),
        api_token=api_token,
    )
    uvicorn.run(app, host=args.host, port=args.port, log_level="info")
    return 0


def cmd_scan(args: argparse.Namespace) -> int:
    report = scan_c_path(args.target)
    if args.sarif:
        _write_text_safe(args.sarif, c_scan_to_sarif(report))
    if args.junit:
        _write_text_safe(args.junit, c_scan_to_junit_xml(report))
    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        status = "PASS" if report.passed else "FAIL"
        print(
            f"[{status}] scanned={report.files_scanned} file(s) "
            f"errors={report.error_count} warnings={report.warning_count}"
        )
        for f in report.findings:
            print(f"  - [{f.severity}] {f.rule_id} @ {f.file}:{f.line}: {f.title}")
            if f.snippet:
                print(f"      Code:    {f.snippet}")
            print(f"      QNX API: {f.qnx_api_ref}")
            print(f"      Fix:     {f.suggested_fix}")
    if not report.passed:
        return 1
    if args.strict and report.warning_count > 0:
        return 1
    return 0


def cmd_check_image(args: argparse.Namespace) -> int:
    report = check_image_path(args.image_file)
    if args.sarif:
        _write_text_safe(args.sarif, image_check_to_sarif(report))
    if args.junit:
        _write_text_safe(args.junit, image_check_to_junit_xml(report))
    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        status = "PASS" if report.passed else "FAIL"
        print(
            f"[{status}] image={report.target} "
            f"errors={report.error_count} warnings={report.warning_count}"
        )
        for f in report.findings:
            print(f"  - [{f.severity}] {f.rule_id} @ {f.file}:{f.line}: {f.title}")
            if f.snippet:
                print(f"      Line:    {f.snippet}")
            print(f"      QNX Ref: {f.qnx_ref}")
            print(f"      Fix:     {f.suggested_fix}")
    if not report.passed:
        return 1
    if args.strict and report.warning_count > 0:
        return 1
    return 0


def cmd_inspect(args: argparse.Namespace) -> int:
    from .server import _send_live_agent_cmd

    token = args.agent_token or os.environ.get("QNX_HAM_AGENT_TOKEN", "").strip()
    try:
        tree = _send_live_agent_cmd(args.qemu_host, args.qemu_port, "INSPECT_HAM", token, timeout=5.0)
    except Exception as exc:
        print(f"Error connecting to QNX target agent ({args.qemu_host}:{args.qemu_port}): {exc}", file=sys.stderr)
        return 1
    if tree.get("ok") is False:
        print(f"Error inspecting /proc/ham: {tree.get('error', 'unknown')}", file=sys.stderr)
        return 1

    exported_yaml = ham_tree_to_topology_yaml(tree, name=args.name)
    if args.export_yaml:
        Path(args.export_yaml).write_text(exported_yaml, encoding="utf-8", newline="\n")

    if args.json:
        print(json.dumps({"tree": tree, "exported_yaml": exported_yaml}, indent=2))
    else:
        print(
            f"[/proc/ham] mounted={tree.get('proc_ham_mounted')} "
            f"ham_pid={tree.get('ham_pid')} guardian_pid={tree.get('guardian_pid')} "
            f"entities={tree.get('entity_count', 0)}"
        )
        for ent in tree.get("entities", []):
            print(f"  Entity: {ent.get('name')}")
            for cond in ent.get("conditions", []):
                acts = ", ".join(cond.get("actions", []))
                print(f"    - Condition {cond.get('name')}: [{acts}]")
        if args.export_yaml:
            print(f"Exported reverse-discovered ha-topology.yaml to {args.export_yaml}")
    return 0


def cmd_mcp(args: argparse.Namespace) -> int:
    return serve_stdio(Path(args.repo_root).resolve())


def cmd_export_demo(args: argparse.Namespace) -> int:
    written = export_static_demo(Path(args.repo_root).resolve(), Path(args.out))
    print(f"Exported zero-backend static demo bundle to {Path(args.out).resolve()} ({len(written)} files):")
    for fpath in written:
        print(f"  - {fpath.name} ({fpath.stat().st_size} bytes)")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="qnx-ham",
        description=(
            "QNX-HAM Studio CLI: audit, scan, check-image, inspect, generate, synthesize, "
            "check-evidence, run-proof, serve, mcp, and export-demo for QNX OS 8.0."
        ),
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_audit = sub.add_parser("audit", help="Run 12-rule QNX 8.0 HAM/HA-reopen static SPOF audit")
    p_audit.add_argument("topology", help="Path to ha-topology.yaml")
    p_audit.add_argument("--json", action="store_true", help="Emit JSON output")
    p_audit.add_argument("--diff", action="store_true", help="Show unified YAML repair diff")
    p_audit.add_argument("--strict", action="store_true", help="Exit 1 on warnings too")
    p_audit.add_argument("--junit", help="Write JUnit XML report to path")
    p_audit.add_argument("--sarif", help="Write SARIF 2.1.0 report to path")
    p_audit.add_argument("--write-repaired", help="Write auto-repaired YAML to path")
    p_audit.set_defaults(func=cmd_audit)

    p_gen = sub.add_parser("generate", help="Generate hardened QNX 8.0 C11 (libham + dup2 HA-reopen) scaffold + Makefile")
    p_gen.add_argument("topology", help="Path to ha-topology.yaml")
    p_gen.add_argument("-o", "--out", required=True, help="Output directory")
    p_gen.add_argument("--json", action="store_true", help="Emit JSON summary")
    p_gen.set_defaults(func=cmd_generate)

    p_syn = sub.add_parser("synthesize", help="Synthesize a verified ha-topology.yaml from natural language")
    p_syn.add_argument("prompt", help="Natural-language resilience requirement")
    p_syn.add_argument("-o", "--out", help="Optional output YAML path")
    p_syn.add_argument("--json", action="store_true", help="Emit JSON response")
    p_syn.set_defaults(func=cmd_synthesize)

    p_ev = sub.add_parser("check-evidence", help="Verify recorded QNX 8.0 proof evidence and SHA256SUMS.txt integrity")
    p_ev.add_argument("evidence_dir", help="Path to evidence directory containing proof_summary.json")
    p_ev.add_argument("--junit", help="Write JUnit XML report")
    p_ev.add_argument("--markdown", help="Write Markdown verification report")
    p_ev.add_argument("--manifest", action="store_true", help="Regenerate SHA256SUMS.txt before verification")
    p_ev.add_argument("--skip-sha256", action="store_true", help="Skip SHA256SUMS.txt verification")
    p_ev.set_defaults(func=cmd_check_evidence)

    p_proof = sub.add_parser("run-proof", help="Execute live multi-trial fault-injection proof suite on QNX 8.0 QEMU")
    p_proof.add_argument("-o", "--out", default="evidence/qnx800-x86_64-qemu", help="Evidence output directory")
    p_proof.add_argument("--trials", type=int, default=10, help="Trials per scenario (default: 10 -> 60 managed + 60 baseline)")
    p_proof.add_argument("--vm-dir", default=str(Path.home() / "qnx-vm" / "qnx800-ham-qemu"))
    p_proof.add_argument("--qemu-bin", default=None)
    p_proof.add_argument("--serial-port", type=int, default=4444)
    p_proof.add_argument("--agent-port", type=int, default=5555)
    p_proof.add_argument("--agent-token", default="", help="Optional TCP agent auth token (auto-generated if omitted)")
    p_proof.set_defaults(func=cmd_run_proof)

    p_srv = sub.add_parser("serve", help="Launch the QNX-HAM Studio Web Workbench, MCP HTTP, and A2A Discovery server")
    p_srv.add_argument("--host", default="127.0.0.1")
    p_srv.add_argument("--port", type=int, default=8080)
    p_srv.add_argument("--mode", choices=["replay", "live"], default="replay")
    p_srv.add_argument("--qemu-host", default="127.0.0.1")
    p_srv.add_argument("--qemu-port", type=int, default=5555)
    p_srv.add_argument("--agent-token", default="", help="Optional token for authenticated QNX target TCP agent")
    p_srv.add_argument(
        "--api-token",
        default="",
        help="Optional X-API-Key/Bearer token protecting /api/live/*, /api/synthesize, and /mcp",
    )
    p_srv.add_argument("--repo-root", default=".")
    p_srv.set_defaults(func=cmd_serve)

    p_scan = sub.add_parser("scan", help="Static-scan real QNX C/C++ source files for 12 QNX 8.0 HAM/ResMgr anti-patterns")
    p_scan.add_argument("target", help="Path to a .c/.h file or source directory")
    p_scan.add_argument("--json", action="store_true", help="Emit JSON output")
    p_scan.add_argument("--strict", action="store_true", help="Exit 1 on warnings too")
    p_scan.add_argument("--sarif", help="Write SARIF 2.1.0 report to path")
    p_scan.add_argument("--junit", help="Write JUnit XML report to path")
    p_scan.set_defaults(func=cmd_scan)

    p_img = sub.add_parser("check-image", help="Static-check QNX mkqnximage system_files.custom or .build IFS files for HAM readiness")
    p_img.add_argument("image_file", help="Path to system_files.custom or .build file")
    p_img.add_argument("--json", action="store_true", help="Emit JSON output")
    p_img.add_argument("--strict", action="store_true", help="Exit 1 on warnings too")
    p_img.add_argument("--sarif", help="Write SARIF 2.1.0 report to path")
    p_img.add_argument("--junit", help="Write JUnit XML report to path")
    p_img.set_defaults(func=cmd_check_image)

    p_insp = sub.add_parser("inspect", help="Introspect live QNX 8.0 /proc/ham tree and optionally export ha-topology.yaml")
    p_insp.add_argument("--qemu-host", default="127.0.0.1")
    p_insp.add_argument("--qemu-port", type=int, default=5555)
    p_insp.add_argument("--agent-token", default="", help="Optional QNX target TCP agent token")
    p_insp.add_argument("--name", default="discovered-qnx8-ham", help="Metadata name for exported YAML")
    p_insp.add_argument("--export-yaml", help="Write reverse-discovered ha-topology.yaml to path")
    p_insp.add_argument("--json", action="store_true", help="Emit JSON output")
    p_insp.set_defaults(func=cmd_inspect)

    p_mcp = sub.add_parser("mcp", help="Run the QNX-HAM Studio Model Context Protocol (MCP) stdio server")
    p_mcp.add_argument("--repo-root", default=".")
    p_mcp.set_defaults(func=cmd_mcp)

    p_demo = sub.add_parser("export-demo", help="Export zero-backend static GitHub Pages bundle of the Workbench")
    p_demo.add_argument("-o", "--out", default="docs/demo", help="Output directory (default: docs/demo)")
    p_demo.add_argument("--repo-root", default=".")
    p_demo.set_defaults(func=cmd_export_demo)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
