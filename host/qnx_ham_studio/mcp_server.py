"""Zero-dependency Model Context Protocol (MCP) JSON-RPC 2.0 server (stdio + Streamable HTTP)."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

from . import __version__
from .ai_advisor import explain_audit_report, synthesize_topology_from_prompt
from .auditor import audit_topology
from .c_scanner import scan_c_text
from .codegen import generate_all_scaffold_files
from .image_checker import check_image_text
from .reports import verify_sha256_manifest
from .schema import load_topology_text

MCP_PROTOCOL_VERSION = "2025-03-26"

MCP_TOOLS: list[dict[str, Any]] = [
    {
        "name": "audit_topology",
        "description": (
            "Run QNX-HAM Studio's 12-rule QNX OS 8.0 HAM & HA-reopen static SPOF auditor "
            "(HAM001-HAM012, including HAMHBEATMIN >= 1000ms) and return findings plus a unified YAML repair diff."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "yaml_text": {
                    "type": "string",
                    "description": "Raw YAML text conforming to apiVersion: qnx-ham-studio/v1.",
                }
            },
            "required": ["yaml_text"],
            "additionalProperties": False,
        },
    },
    {
        "name": "generate_scaffold",
        "description": (
            "Generate hardened QNX OS 8.0 C11 Resource Manager (libham), FD-preserving HA client (dup2), "
            "header config, cross-compilation Makefile (qcc), and target launch script from a validated YAML topology."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "yaml_text": {
                    "type": "string",
                    "description": "Raw YAML text conforming to apiVersion: qnx-ham-studio/v1.",
                }
            },
            "required": ["yaml_text"],
            "additionalProperties": False,
        },
    },
    {
        "name": "synthesize_topology",
        "description": (
            "Synthesize a QNX OS 8.0 HAM-compliant ha-topology.yaml from a natural-language resilience requirement "
            "(medical, automotive, robotics, or general microkernel Resource Manager)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "prompt": {
                    "type": "string",
                    "description": "Natural-language resilience specification (max 2000 chars).",
                }
            },
            "required": ["prompt"],
            "additionalProperties": False,
        },
    },
    {
        "name": "scan_c_source",
        "description": (
            "Static-scan real QNX C/C++ source code against 12 QNX OS 8.0 HAM/ResMgr anti-pattern rules "
            "(QNXC001-QNXC012: HAMHBEATMIN violation, _IO_STAT/EEXIST circular deadlock, missing SIGKILL on "
            "CONDHBEATMISSEDHIGH, legacy QNX 7.1 libha usage, dangling _RESMGR_PTR stack buffer, premature "
            "PROCMGR_AID_SPAWN drop, Linux /proc/<pid>/fd paths, and private pulse channels)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "source_text": {
                    "type": "string",
                    "description": "Raw C/C++ source text to scan.",
                },
                "filename": {
                    "type": "string",
                    "description": "Optional display filename (default: driver.c).",
                },
            },
            "required": ["source_text"],
            "additionalProperties": False,
        },
    },
    {
        "name": "check_qnx_image",
        "description": (
            "Static-check QNX OS 8.0 mkqnximage system_files.custom or .build IFS files against QNXIMG001-QNXIMG006 "
            "(libham.so.2, libham.so symlink, ham daemon, hamctrl, waitfor /proc/ham, and legacy libha.so rejection)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "image_text": {
                    "type": "string",
                    "description": "Raw text of system_files.custom or .build file.",
                },
                "filename": {
                    "type": "string",
                    "description": "Optional display filename (default: system_files.custom).",
                },
            },
            "required": ["image_text"],
            "additionalProperties": False,
        },
    },
    {
        "name": "get_proof_evidence",
        "description": (
            "Return the recorded QNX OS 8.0 QEMU 120-trial (60 contrast baseline + 60 managed + 2-RM) "
            "functional fault-injection proof summary together with live SHA256SUMS.txt integrity verification."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
    },
]


def _jsonrpc_error(req_id: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}


def _jsonrpc_result(req_id: Any, result: Any) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _list_resources(repo_root: Path) -> list[dict[str, Any]]:
    resources: list[dict[str, Any]] = [
        {
            "uri": "qnx-ham://llms.txt",
            "name": "QNX-HAM Studio LLMs Guide",
            "description": "Machine-readable architectural summary, QNX 8.0 APIs, and CLI reference.",
            "mimeType": "text/plain",
        },
        {
            "uri": "qnx-ham://evidence/summary",
            "name": "QNX 8.0 120-Trial Proof Summary",
            "description": "Recorded QNX OS 8.0 QEMU fault-injection verification summary JSON (60 baseline + 60 managed).",
            "mimeType": "application/json",
        },
    ]
    topo_dir = repo_root / "topologies"
    if topo_dir.exists():
        for p in sorted(topo_dir.glob("*.yaml")):
            resources.append(
                {
                    "uri": f"qnx-ham://topologies/{p.name}",
                    "name": f"Topology: {p.name}",
                    "description": f"Declarative QNX 8.0 HA topology ({p.name}).",
                    "mimeType": "application/yaml",
                }
            )
    return resources


def _read_resource(repo_root: Path, uri: str) -> dict[str, Any]:
    if uri == "qnx-ham://llms.txt":
        p = repo_root / "llms.txt"
        if not p.is_file():
            raise FileNotFoundError("llms.txt not found")
        return {"contents": [{"uri": uri, "mimeType": "text/plain", "text": p.read_text(encoding="utf-8")}]}

    if uri == "qnx-ham://evidence/summary":
        p = repo_root / "evidence" / "qnx800-x86_64-qemu" / "proof_summary.json"
        if not p.is_file():
            raise FileNotFoundError("proof_summary.json not found")
        return {"contents": [{"uri": uri, "mimeType": "application/json", "text": p.read_text(encoding="utf-8")}]}

    prefix = "qnx-ham://topologies/"
    if uri.startswith(prefix):
        name = uri[len(prefix):]
        if "/" in name or "\\" in name or ".." in name or not name.endswith(".yaml"):
            raise ValueError(f"Invalid topology resource URI: {uri}")
        topo_dir = (repo_root / "topologies").resolve()
        target = (topo_dir / name).resolve()
        if not target.is_relative_to(topo_dir) or not target.is_file():
            raise FileNotFoundError(f"Topology not found: {name}")
        return {"contents": [{"uri": uri, "mimeType": "application/yaml", "text": target.read_text(encoding="utf-8")}]}

    raise FileNotFoundError(f"Unknown MCP resource URI: {uri}")


def _require_str_arg(arguments: dict[str, Any], key: str, allowed_keys: set[str], max_len: int = 131_072) -> str:
    extra = set(arguments.keys()) - allowed_keys
    if extra:
        raise ValueError(f"Unexpected argument(s): {', '.join(sorted(extra))}")
    if key not in arguments or not isinstance(arguments[key], str):
        raise ValueError(f"Argument '{key}' must be a non-empty string.")
    val = arguments[key]
    if not val.strip():
        raise ValueError(f"Argument '{key}' must not be empty.")
    if len(val) > max_len:
        raise ValueError(f"Argument '{key}' exceeds maximum length ({max_len} chars).")
    return val


def _optional_str_arg(arguments: dict[str, Any], key: str, default: str, max_len: int = 128) -> str:
    if key not in arguments or arguments[key] is None:
        return default
    if not isinstance(arguments[key], str):
        raise ValueError(f"Argument '{key}' must be a string.")
    return arguments[key][:max_len]


def _call_tool(repo_root: Path, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    try:
        if name == "audit_topology":
            yaml_text = _require_str_arg(arguments, "yaml_text", {"yaml_text"})
            spec = load_topology_text(yaml_text)
            report = audit_topology(spec, yaml_text)
            payload = {"report": report.to_dict(), "advice": explain_audit_report(report)}
            return {"content": [{"type": "text", "text": json.dumps(payload, indent=2)}], "isError": False}

        if name == "generate_scaffold":
            yaml_text = _require_str_arg(arguments, "yaml_text", {"yaml_text"})
            spec = load_topology_text(yaml_text)
            if not spec.entities:
                raise ValueError("Topology defines no entities.")
            payload = {
                "topology": spec.metadata.name,
                "files": generate_all_scaffold_files(spec),
            }
            return {"content": [{"type": "text", "text": json.dumps(payload, indent=2)}], "isError": False}

        if name == "scan_c_source":
            source_text = _require_str_arg(arguments, "source_text", {"source_text", "filename"})
            filename = _optional_str_arg(arguments, "filename", "driver.c", max_len=128)
            report = scan_c_text(source_text, filename=filename)
            return {"content": [{"type": "text", "text": json.dumps(report.to_dict(), indent=2)}], "isError": False}

        if name == "check_qnx_image":
            image_text = _require_str_arg(arguments, "image_text", {"image_text", "filename"})
            filename = _optional_str_arg(arguments, "filename", "system_files.custom", max_len=128)
            report = check_image_text(image_text, filename=filename)
            return {"content": [{"type": "text", "text": json.dumps(report.to_dict(), indent=2)}], "isError": False}

        if name == "synthesize_topology":
            prompt = _require_str_arg(arguments, "prompt", {"prompt"}, max_len=2000).strip()
            payload = synthesize_topology_from_prompt(prompt)
            return {"content": [{"type": "text", "text": json.dumps(payload, indent=2)}], "isError": False}

        if name == "get_proof_evidence":
            if arguments:
                raise ValueError(f"Unexpected argument(s): {', '.join(sorted(arguments.keys()))}")
            ev_dir = repo_root / "evidence" / "qnx800-x86_64-qemu"
            summary_path = ev_dir / "proof_summary.json"
            summary = json.loads(summary_path.read_text(encoding="utf-8")) if summary_path.is_file() else None
            sha_ok, sha_errors = verify_sha256_manifest(ev_dir)
            payload = {
                "sha256_verified": sha_ok,
                "sha256_errors": sha_errors,
                "summary": summary,
            }
            return {"content": [{"type": "text", "text": json.dumps(payload, indent=2)}], "isError": False}

        raise ValueError(f"Unknown MCP tool: {name}")
    except Exception as exc:
        return {"content": [{"type": "text", "text": json.dumps({"error": str(exc)})}], "isError": True}


def handle_mcp_request(repo_root: Path, message: dict[str, Any]) -> dict[str, Any] | None:
    """Process one JSON-RPC 2.0 MCP message and return the response dict (or None for notifications)."""
    if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
        return _jsonrpc_error(message.get("id") if isinstance(message, dict) else None, -32600, "Invalid JSON-RPC 2.0 request")

    is_notification = "id" not in message
    req_id = message.get("id")
    method = message.get("method")
    if isinstance(method, str) and method.startswith("notifications/"):
        return None
    params = message.get("params")
    if params is None:
        params = {}
    if not isinstance(params, dict):
        return None if is_notification else _jsonrpc_error(req_id, -32602, "params must be a JSON object")

    if method == "ping":
        return None if is_notification else _jsonrpc_result(req_id, {})
    if is_notification:
        # Per JSON-RPC 2.0 Section 4.1, servers MUST NOT reply to notifications (messages without "id").
        return None
    if method == "initialize":
        return _jsonrpc_result(
            req_id,
            {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {
                    "tools": {"listChanged": False},
                    "resources": {"subscribe": False, "listChanged": False},
                },
                "serverInfo": {"name": "qnx-ham-studio", "version": __version__},
                "instructions": (
                    "Audit QNX OS 8.0 HAM topologies (HAM001-HAM012), scan QNX C/C++ sources (QNXC001-QNXC012), "
                    "check mkqnximage/IFS snippets (QNXIMG001-QNXIMG006), generate hardened C11 scaffolds, "
                    "synthesize ha-topology.yaml specs, and inspect SHA-256 verified 120-trial + 2-RM proof evidence. "
                    "Never emit QNX OS latency benchmarks (QDL v7 Section 4.6(i))."
                ),
            },
        )
    if method == "tools/list":
        return _jsonrpc_result(req_id, {"tools": MCP_TOOLS})
    if method == "tools/call":
        tool_name = params.get("name")
        arguments = params["arguments"] if "arguments" in params and params["arguments"] is not None else {}
        if not isinstance(tool_name, str) or not isinstance(arguments, dict):
            return _jsonrpc_error(req_id, -32602, "tools/call requires string 'name' and object 'arguments'")
        return _jsonrpc_result(req_id, _call_tool(repo_root, tool_name, arguments))
    if method == "resources/list":
        return _jsonrpc_result(req_id, {"resources": _list_resources(repo_root)})
    if method == "resources/read":
        uri = params.get("uri")
        if not isinstance(uri, str):
            return _jsonrpc_error(req_id, -32602, "resources/read requires string 'uri'")
        try:
            return _jsonrpc_result(req_id, _read_resource(repo_root, uri))
        except Exception as exc:
            return _jsonrpc_error(req_id, -32002, str(exc))

    if is_notification:
        return None
    return _jsonrpc_error(req_id, -32601, f"Method not found: {method}")


def serve_stdio(repo_root: Path) -> int:
    """Run the MCP JSON-RPC 2.0 server over stdin/stdout (newline-delimited JSON, bounded line size)."""
    max_line = 262_144
    while True:
        line = sys.stdin.readline(max_line + 1)
        if not line:
            break
        if len(line) > max_line and not line.endswith("\n"):
            # Drain remainder of oversized line cleanly and emit JSON-RPC error
            while True:
                extra = sys.stdin.readline(max_line)
                if not extra or extra.endswith("\n"):
                    break
            resp = _jsonrpc_error(None, -32600, f"Request exceeds {max_line} byte limit")
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()
            continue
        text = line.strip()
        if not text:
            continue
        try:
            msg = json.loads(text)
        except json.JSONDecodeError as exc:
            resp = _jsonrpc_error(None, -32700, f"Parse error: {exc}")
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()
            continue
        resp = handle_mcp_request(repo_root, msg)
        if resp is not None:
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()
    return 0
