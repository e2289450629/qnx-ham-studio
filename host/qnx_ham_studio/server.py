"""Hardened FastAPI dual-mode (Live QNX 8.0 QEMU + Recorded Replay) Workbench & Agent Discovery server."""

from __future__ import annotations

import hmac
import json
import os
import re
import socket
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from . import __version__
from .ai_advisor import explain_audit_report, synthesize_topology_from_prompt
from .auditor import audit_topology
from .c_scanner import scan_c_text
from .codegen import generate_all_scaffold_files
from .ham_inspector import ham_tree_to_topology_yaml
from .image_checker import check_image_text
from .mcp_server import handle_mcp_request
from .reports import (
    audit_to_junit_xml,
    audit_to_sarif,
    c_scan_to_sarif,
    image_check_to_sarif,
    proof_to_junit_xml,
    proof_to_markdown,
    verify_sha256_manifest,
)
from .schema import load_topology_text

_SAFE_ENTITY_RE = re.compile(r"\A[A-Za-z0-9_-]{1,64}\Z")
_SAFE_FILENAME_RE = re.compile(r"[^A-Za-z0-9._/-]+")

MAX_REQUEST_BODY_BYTES = 262_144  # 256 KiB
MAX_AGENT_RESPONSE_BYTES = 262_144  # 256 KiB


def _sanitize_display_filename(name: str, default: str) -> str:
    cleaned = name.replace("\\", "/").strip()
    parts = [p for p in cleaned.split("/") if p and p not in (".", "..")]
    joined = "/".join(parts)
    joined = _SAFE_FILENAME_RE.sub("_", joined).strip("./")
    if not joined:
        return default
    return joined[:128]

FAVICON_SVG = (
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24">'
    '<rect x="1" y="1" width="22" height="22" rx="4" fill="#0d1117" stroke="#3b4d66" stroke-width="1.4"/>'
    '<path d="M12 4.5L18 7v4.8c0 3.7-2.6 6-6 7.2-3.4-1.2-6-3.5-6-7.2V7z" fill="#141c27" stroke="#18b89a" stroke-width="1.5" stroke-linejoin="round"/>'
    '<path d="M7.5 11.8h2.2l1.2-2.6 1.6 5.2 1.1-3.1 1 .5h2" fill="none" stroke="#18b89a" stroke-width="1.5" '
    'stroke-linecap="round" stroke-linejoin="round"/>'
    '<circle cx="16.6" cy="11.8" r="1.2" fill="#4da3ff"/>'
    "</svg>"
)

SECURITY_HEADERS: dict[str, str] = {
    "Content-Security-Policy": (
        "default-src 'self'; "
        "script-src 'self'; "
        "style-src 'self' https://fonts.googleapis.com; "
        "font-src 'self' https://fonts.gstatic.com data:; "
        "img-src 'self' data:; "
        "connect-src 'self'; "
        "object-src 'none'; "
        "frame-ancestors 'none'; "
        "base-uri 'self'; "
        "form-action 'self'"
    ),
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
}


class AuditRequest(BaseModel):
    yaml_text: str = Field(..., min_length=1, max_length=131_072)


class SynthesizeRequest(BaseModel):
    prompt: str = Field(..., min_length=1, max_length=2_000)


class InjectRequest(BaseModel):
    action: str = Field(..., min_length=1, max_length=32)


class KillEntityRequest(BaseModel):
    entity_name: str = Field(..., min_length=1, max_length=64)


class ScanCRequest(BaseModel):
    source_text: str = Field(..., min_length=1, max_length=131_072)
    filename: str = Field(default="driver.c", min_length=1, max_length=128)


class CheckImageRequest(BaseModel):
    image_text: str = Field(..., min_length=1, max_length=131_072)
    filename: str = Field(default="system_files.custom", min_length=1, max_length=128)


def _send_live_agent_cmd(host: str, port: int, cmd: str, agent_token: str = "", timeout: float = 4.0) -> dict[str, Any]:
    wire = f"AUTH {agent_token} {cmd.strip()}" if agent_token else cmd.strip()
    with socket.create_connection((host, port), timeout=timeout) as sock:
        sock.sendall((wire + "\n").encode("utf-8"))
        chunks: list[bytes] = []
        total_bytes = 0
        while True:
            part = sock.recv(4096)
            if not part:
                break
            total_bytes += len(part)
            if total_bytes > MAX_AGENT_RESPONSE_BYTES:
                raise RuntimeError(f"QNX target agent response exceeded {MAX_AGENT_RESPONSE_BYTES} byte limit.")
            chunks.append(part)
        raw = b"".join(chunks).decode("utf-8", errors="replace").strip()
        if not raw:
            raise RuntimeError("Empty response from QNX target agent.")
        parsed = json.loads(raw)
        if not isinstance(parsed, dict):
            raise RuntimeError("Malformed non-object JSON response from QNX target agent.")
        return parsed


def _verify_api_token(request: Request, expected_token: str) -> None:
    if not expected_token:
        return
    supplied = request.headers.get("x-api-key", "").strip()
    if not supplied:
        auth = request.headers.get("authorization", "").strip()
        if auth.lower().startswith("bearer "):
            supplied = auth[7:].strip()
    if not supplied or not hmac.compare_digest(supplied.encode("utf-8"), expected_token.encode("utf-8")):
        raise HTTPException(status_code=401, detail="Valid X-API-Key or Authorization Bearer token required.")


_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


def _verify_origin_if_present(request: Request, api_token: str = "") -> None:
    """Enforce MCP 2025-03-26 Streamable HTTP Origin + DNS-rebinding Host validation."""
    from urllib.parse import urlparse

    parsed_req = urlparse(str(request.base_url))
    req_host = (parsed_req.hostname or "").lower()
    is_testclient = bool(request.client and request.client.host == "testclient" and req_host == "testserver")

    # In unauthenticated loopback-only mode, reject non-loopback Host headers (DNS rebinding defense)
    if not api_token and not is_testclient and req_host not in _LOOPBACK_HOSTS:
        raise HTTPException(
            status_code=403,
            detail=f"Rejected non-loopback Host header {req_host!r} in unauthenticated loopback mode.",
        )

    origin = request.headers.get("origin", "").strip()
    if not origin:
        return

    parsed_origin = urlparse(origin)
    allowed_hosts = set(_LOOPBACK_HOSTS)
    # Only allow dynamic Host-derived Origin when an explicit API token is enforced (remote deployments)
    if api_token and req_host:
        allowed_hosts.add(req_host)
    if parsed_origin.scheme not in ("http", "https") or (parsed_origin.hostname or "").lower() not in allowed_hosts:
        raise HTTPException(status_code=403, detail=f"Rejected untrusted cross-origin request from {origin!r}.")


def create_app(
    repo_root: Path | None = None,
    mode: str = "replay",
    qemu_host: str = "127.0.0.1",
    qemu_port: int = 5555,
    agent_token: str | None = None,
    api_token: str | None = None,
) -> FastAPI:
    root = (repo_root or Path(__file__).resolve().parents[2]).resolve()
    web_dir = root / "web"
    topo_dir = root / "topologies"
    evidence_dir = root / "evidence" / "qnx800-x86_64-qemu"

    resolved_agent_token = (
        agent_token if agent_token is not None else os.environ.get("QNX_HAM_AGENT_TOKEN", "").strip()
    )
    resolved_api_token = (
        api_token if api_token is not None else os.environ.get("QNX_HAM_API_TOKEN", "").strip()
    )

    app = FastAPI(
        title="QNX-HAM Studio Workbench",
        version=__version__,
        description=(
            "Declarative High-Availability, Microkernel Self-Healing, and Chaos Verification Workbench "
            "for QNX OS 8.0 (HAM, Guardian mirroring, libham, and FD-preserving dup2 recovery). "
            "Exposes REST APIs, MCP JSON-RPC (/mcp), A2A Agent Card (/.well-known/agent.json), and /llms.txt."
        ),
        license_info={"name": "Apache-2.0", "url": "https://www.apache.org/licenses/LICENSE-2.0"},
    )
    state: dict[str, Any] = {
        "mode": mode,
        "qemu_host": qemu_host,
        "qemu_port": qemu_port,
        "agent_token": resolved_agent_token,
        "api_token": resolved_api_token,
    }

    @app.middleware("http")
    async def security_hardening_middleware(request: Request, call_next: Any) -> Response:
        content_len = request.headers.get("content-length")
        if content_len:
            try:
                if int(content_len) > MAX_REQUEST_BODY_BYTES:
                    return JSONResponse(
                        status_code=413,
                        content={"detail": f"Request body exceeds {MAX_REQUEST_BODY_BYTES} byte limit."},
                        headers=SECURITY_HEADERS,
                    )
            except ValueError:
                return JSONResponse(
                    status_code=400,
                    content={"detail": "Invalid Content-Length header."},
                    headers=SECURITY_HEADERS,
                )
        if request.method in ("POST", "PUT", "PATCH"):
            # Stream chunk-by-chunk with an early bound so chunked Transfer-Encoding cannot OOM memory
            chunks = bytearray()
            async for chunk in request.stream():
                chunks.extend(chunk)
                if len(chunks) > MAX_REQUEST_BODY_BYTES:
                    return JSONResponse(
                        status_code=413,
                        content={"detail": f"Request body exceeds {MAX_REQUEST_BODY_BYTES} byte limit."},
                        headers=SECURITY_HEADERS,
                    )
            request._body = bytes(chunks)
        response = await call_next(request)
        for header, value in SECURITY_HEADERS.items():
            response.headers.setdefault(header, value)
        return response

    def _load_json_safe(path: Path, default: Any) -> Any:
        if path.exists():
            return json.loads(path.read_text(encoding="utf-8"))
        return default

    # ---- SEO, GEO/AIO, AEO & Agent Discovery Routes ----

    @app.get("/favicon.ico", include_in_schema=False)
    def favicon() -> Response:
        return Response(content=FAVICON_SVG, media_type="image/svg+xml")

    @app.get("/og-preview.png", include_in_schema=False)
    def og_preview() -> Response:
        for fname in ("devpost-cover.png", "workbench-guardian-promotion.png"):
            img = root / "docs" / "assets" / fname
            if img.is_file():
                return FileResponse(str(img), media_type="image/png")
        raise HTTPException(status_code=404, detail="Preview image not found.")

    @app.get("/robots.txt", include_in_schema=False)
    def robots_txt() -> PlainTextResponse:
        content = (
            "User-agent: *\n"
            "Allow: /\n"
            "Disallow: /api/live/\n"
            "\n"
            "# Machine-readable AI / Agent discovery\n"
            "# LLMs Guide: /llms.txt\n"
            "# A2A Agent Card: /.well-known/agent.json\n"
            "# MCP Endpoint: /mcp\n"
        )
        return PlainTextResponse(content=content, media_type="text/plain; charset=utf-8")

    @app.get("/llms.txt", tags=["Discovery"], summary="GEO/AIO/AEO machine-readable LLMs guide")
    @app.get("/llms-full.txt", include_in_schema=False)
    def llms_txt() -> PlainTextResponse:
        llms_path = root / "llms.txt"
        if llms_path.is_file():
            return PlainTextResponse(
                content=llms_path.read_text(encoding="utf-8"),
                media_type="text/plain; charset=utf-8",
            )
        return PlainTextResponse(
            content="# QNX-HAM Studio\nDeclarative QNX OS 8.0 HAM Workbench.\n",
            media_type="text/plain; charset=utf-8",
        )

    @app.get(
        "/.well-known/agent.json",
        tags=["Discovery"],
        summary="A2A (Agent-to-Agent) Agent Card discovery manifest",
    )
    @app.get("/.well-known/agent-card.json", include_in_schema=False)
    def a2a_agent_card(request: Request) -> dict[str, Any]:
        base_url = str(request.base_url).rstrip("/")
        return {
            "name": "QNX-HAM Studio",
            "description": (
                "Declarative High-Availability, Microkernel Self-Healing, and Chaos Verification "
                "Workbench for QNX OS 8.0 (HAM, Guardian mirroring, libham, FD-preserving dup2 recovery)."
            ),
            "url": base_url,
            "version": __version__,
            "provider": {
                "organization": "QNX-HAM Studio (Open Source, Apache-2.0)",
                "url": "https://github.com/e2289450629/qnx-ham-studio",
            },
            "documentationUrl": "https://github.com/e2289450629/qnx-ham-studio#readme",
            "capabilities": {
                "streaming": False,
                "pushNotifications": False,
                "stateTransitionHistory": True,
            },
            "authentication": {
                "schemes": ["Bearer", "ApiKey"] if state["api_token"] else ["None (local workbench)"],
            },
            "defaultInputModes": ["application/json", "application/yaml", "text/plain"],
            "defaultOutputModes": ["application/json", "application/xml", "text/markdown", "text/plain"],
            "interfaces": {
                "openapi": f"{base_url}/openapi.json",
                "mcp": f"{base_url}/mcp",
                "llms_txt": f"{base_url}/llms.txt",
            },
            "skills": [
                {
                    "id": "audit_topology",
                    "name": "QNX 8.0 HAM 12-Rule SPOF Auditor",
                    "description": "Audits ha-topology.yaml against HAM001-HAM012 (including HAMHBEATMIN >= 1000ms) and produces a unified repair patch.",
                    "tags": ["qnx", "ham", "spof", "static-analysis", "yaml"],
                    "examples": ["Audit topologies/degraded-spof-bad.yaml and emit repair patch"],
                },
                {
                    "id": "generate_scaffold",
                    "name": "Hardened QNX 8.0 C11 Scaffold Generator",
                    "description": "Generates hardened C11 Resource Manager (libham), FD-preserving HA client (dup2), Makefile (qcc), and launch script.",
                    "tags": ["qnx", "c11", "codegen", "libham", "resmgr"],
                    "examples": ["Generate QNX 8.0 C11 source from topologies/medical-infusion-ha.yaml"],
                },
                {
                    "id": "synthesize_topology",
                    "name": "AI Resilience Topology Synthesizer",
                    "description": "Synthesizes a verified QNX OS 8.0 HAM topology from natural language requirements.",
                    "tags": ["qnx", "ham", "synthesis", "safety-critical"],
                    "examples": ["Medical infusion pump sensor with safe hold fallback"],
                },
                {
                    "id": "scan_c_source",
                    "name": "QNX 8.0 C/C++ HAM Anti-Pattern Scanner",
                    "description": "Scans real QNX C/C++ source code against 12 rules (QNXC001-QNXC012) with SARIF 2.1.0 & JUnit XML export.",
                    "tags": ["qnx", "c11", "static-analysis", "libham", "sarif", "migration"],
                    "examples": ["Scan examples/flawed_lidar_driver.c for QNX 8.0 HAM bugs"],
                },
                {
                    "id": "check_qnx_image",
                    "name": "QNX 8.0 mkqnximage / IFS HAM Checker",
                    "description": "Audits system_files.custom and .build IFS files against QNXIMG001-QNXIMG006 (libham.so.2, ham, hamctrl, waitfor /proc/ham).",
                    "tags": ["qnx", "ifs", "mkqnximage", "deployment", "ci"],
                    "examples": ["Check examples/flawed_system_files.custom before building QNX IFS"],
                },
                {
                    "id": "inspect_proof_evidence",
                    "name": "QNX 8.0 120-Trial Proof & SHA-256 Evidence Inspector",
                    "description": "Retrieves Section 4.6(i)-compliant functional verification results (60 baseline + 60 managed + 2-RM) and SHA-256 integrity status.",
                    "tags": ["qnx", "chaos-engineering", "verification", "junit", "sha256"],
                    "examples": ["Verify 120-trial QNX 8.0 QEMU proof summary and SHA256SUMS.txt"],
                },
            ],
        }

    @app.post("/mcp", tags=["Discovery"], summary="Model Context Protocol (MCP) Streamable HTTP JSON-RPC 2.0 endpoint")
    async def mcp_http_endpoint(request: Request) -> Response:
        _verify_origin_if_present(request, state["api_token"])
        ctype = request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
        if ctype != "application/json":
            raise HTTPException(status_code=415, detail="MCP Streamable HTTP endpoint requires Content-Type: application/json.")
        _verify_api_token(request, state["api_token"])
        try:
            payload = await request.json()
        except Exception as exc:
            return JSONResponse(
                status_code=400,
                content={"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": f"Invalid JSON: {exc}"}},
            )
        result = handle_mcp_request(root, payload)
        if result is None:
            return Response(status_code=202)
        return JSONResponse(content=result)

    # ---- Workbench REST API Routes ----

    @app.get("/api/health", tags=["System"], summary="Check workbench status, live QEMU reachability, and evidence availability")
    def api_health() -> dict[str, Any]:
        live_reachable = False
        try:
            probe = _send_live_agent_cmd(state["qemu_host"], state["qemu_port"], "STATUS", state["agent_token"], timeout=0.4)
            live_reachable = (probe.get("ok") is not False) and ("ham" in probe)
        except Exception:
            live_reachable = False
        sha_ok, _ = verify_sha256_manifest(evidence_dir)
        return {
            "status": "ok",
            "version": __version__,
            "mode": state["mode"],
            "live_reachable": live_reachable,
            "evidence_present": (evidence_dir / "proof_summary.json").exists(),
            "evidence_sha256_valid": sha_ok,
            "api_auth_enabled": bool(state["api_token"]),
        }

    @app.get("/api/topologies", tags=["Topologies"], summary="List bundled declarative QNX 8.0 HA topologies")
    def api_list_topologies() -> dict[str, Any]:
        items = []
        if topo_dir.exists():
            for p in sorted(topo_dir.glob("*.yaml")):
                items.append({"name": p.name, "yaml_text": p.read_text(encoding="utf-8")})
        return {"topologies": items}

    @app.post("/api/audit", tags=["Topologies"], summary="Run 12-rule QNX 8.0 SPOF audit and auto-repair diff")
    def api_audit(req: AuditRequest) -> dict[str, Any]:
        try:
            spec = load_topology_text(req.yaml_text)
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"Invalid YAML topology: {exc}") from exc
        report = audit_topology(spec, req.yaml_text)
        advice = explain_audit_report(report)
        return {
            "report": report.to_dict(),
            "advice": advice,
            "spec": spec.model_dump(),
            "junit_xml": audit_to_junit_xml(report),
            "sarif": json.loads(audit_to_sarif(report)),
        }

    @app.post("/api/generate", tags=["Topologies"], summary="Generate hardened multi-entity QNX 8.0 C11 scaffold and Makefile")
    def api_generate(req: AuditRequest) -> dict[str, Any]:
        try:
            spec = load_topology_text(req.yaml_text)
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"Invalid YAML topology: {exc}") from exc
        if not spec.entities:
            raise HTTPException(status_code=400, detail="Invalid YAML topology: entities list must not be empty.")
        try:
            files = generate_all_scaffold_files(spec)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return {
            "topology": spec.metadata.name,
            "files": files,
        }

    @app.get("/api/examples/c", tags=["C Scanner"], summary="List bundled QNX 8.0 C11 samples for the static scanner")
    def api_list_c_examples() -> dict[str, Any]:
        samples: list[dict[str, str]] = []
        candidates = [
            ("examples/flawed_lidar_driver.c", root / "examples" / "flawed_lidar_driver.c"),
            ("target/src/aegis_sensor_rm.c", root / "target" / "src" / "aegis_sensor_rm.c"),
            ("target/src/aegis_ctrl_client.c", root / "target" / "src" / "aegis_ctrl_client.c"),
        ]
        for label, fpath in candidates:
            if fpath.is_file():
                samples.append({"name": label, "source_text": fpath.read_text(encoding="utf-8", errors="replace")})
        return {"samples": samples}

    @app.get("/api/examples/images", tags=["Image Checker"], summary="List bundled QNX 8.0 mkqnximage / IFS samples")
    def api_list_image_examples() -> dict[str, Any]:
        samples: list[dict[str, str]] = []
        candidates = [
            ("examples/flawed_system_files.custom", root / "examples" / "flawed_system_files.custom"),
            ("examples/valid_system_files.custom", root / "examples" / "valid_system_files.custom"),
        ]
        for label, fpath in candidates:
            if fpath.is_file():
                samples.append({"name": label, "image_text": fpath.read_text(encoding="utf-8", errors="replace")})
        return {"samples": samples}

    @app.post("/api/scan-c", tags=["C Scanner"], summary="Static-scan real QNX C/C++ source for 12 HAM/ResMgr anti-patterns (+ SARIF 2.1.0)")
    def api_scan_c(req: ScanCRequest) -> dict[str, Any]:
        safe_name = _sanitize_display_filename(req.filename, "driver.c")
        try:
            report = scan_c_text(req.source_text, filename=safe_name)
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"Invalid C source scan request: {exc}") from exc
        return {
            "report": report.to_dict(),
            "sarif": json.loads(c_scan_to_sarif(report)),
        }

    @app.post("/api/check-image", tags=["Image Checker"], summary="Static-check QNX mkqnximage system_files.custom or .build IFS file")
    def api_check_image(req: CheckImageRequest) -> dict[str, Any]:
        safe_name = _sanitize_display_filename(req.filename, "system_files.custom")
        try:
            report = check_image_text(req.image_text, filename=safe_name)
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"Invalid image check request: {exc}") from exc
        return {
            "report": report.to_dict(),
            "sarif": json.loads(image_check_to_sarif(report)),
        }

    @app.post("/api/synthesize", tags=["Topologies"], summary="Synthesize a validated QNX 8.0 HA topology from natural language")
    def api_synthesize(req: SynthesizeRequest, request: Request) -> dict[str, Any]:
        _verify_origin_if_present(request, state["api_token"])
        _verify_api_token(request, state["api_token"])
        if not req.prompt.strip():
            raise HTTPException(status_code=400, detail="Prompt must not be empty.")
        return synthesize_topology_from_prompt(req.prompt)

    @app.get("/api/evidence", tags=["Evidence"], summary="Retrieve recorded QNX 8.0 120-trial proof evidence and SHA-256 manifest")
    def api_evidence() -> dict[str, Any]:
        summary = _load_json_safe(evidence_dir / "proof_summary.json", None)
        timeline = _load_json_safe(evidence_dir / "recorded_timeline.json", [])
        ham_log = (
            (evidence_dir / "ham_daemon_excerpt.log").read_text(encoding="utf-8", errors="replace")
            if (evidence_dir / "ham_daemon_excerpt.log").exists()
            else ""
        )
        manifest = (
            (evidence_dir / "SHA256SUMS.txt").read_text(encoding="utf-8", errors="replace")
            if (evidence_dir / "SHA256SUMS.txt").exists()
            else ""
        )
        ham_tree = _load_json_safe(evidence_dir / "ham_tree.json", None)
        multi_rm_proof = _load_json_safe(evidence_dir / "multi_rm_proof.json", None)
        sha_ok, sha_errors = verify_sha256_manifest(evidence_dir)
        return {
            "summary": summary,
            "timeline": timeline,
            "ham_log": ham_log,
            "ham_tree": ham_tree,
            "multi_rm_proof": multi_rm_proof,
            "sha256_manifest": manifest,
            "sha256_verified": sha_ok,
            "sha256_errors": sha_errors,
        }

    @app.get("/api/evidence/report.md", tags=["Evidence"], summary="Download Section 4.6(i)-compliant Markdown verification report")
    def api_evidence_markdown() -> Response:
        summary = _load_json_safe(evidence_dir / "proof_summary.json", None)
        if summary is None:
            raise HTTPException(status_code=404, detail="No proof_summary.json evidence recorded yet.")
        md = proof_to_markdown(summary)
        return PlainTextResponse(
            content=md,
            media_type="text/markdown; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="qnx-ham-verification-report.md"'},
        )

    @app.get("/api/evidence/junit.xml", tags=["Evidence"], summary="Download CI-ready JUnit XML proof report")
    def api_evidence_junit() -> Response:
        summary = _load_json_safe(evidence_dir / "proof_summary.json", None)
        if summary is None:
            raise HTTPException(status_code=404, detail="No proof_summary.json evidence recorded yet.")
        xml_text = proof_to_junit_xml(summary)
        return PlainTextResponse(
            content=xml_text,
            media_type="application/xml; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="qnx-ham-proof-junit.xml"'},
        )

    @app.get("/api/live/status", tags=["Live Target"], summary="Poll live QNX 8.0 QEMU target microkernel state")
    def api_live_status(request: Request) -> dict[str, Any]:
        _verify_origin_if_present(request, state["api_token"])
        _verify_api_token(request, state["api_token"])
        try:
            res = _send_live_agent_cmd(state["qemu_host"], state["qemu_port"], "STATUS", state["agent_token"])
        except Exception as exc:
            raise HTTPException(status_code=503, detail=f"Live QNX QEMU target unreachable: {exc}") from exc
        if res.get("ok") is False or "ham" not in res:
            err = res.get("error", "malformed_agent_status")
            status_code = 401 if err == "unauthorized" else 502
            raise HTTPException(status_code=status_code, detail=f"QNX target agent error: {err}")
        return res

    @app.get("/api/live/ham-tree", tags=["Live Target"], summary="Introspect live QNX 8.0 /proc/ham tree and reverse-export YAML")
    def api_live_ham_tree(request: Request) -> dict[str, Any]:
        _verify_origin_if_present(request, state["api_token"])
        _verify_api_token(request, state["api_token"])
        try:
            tree = _send_live_agent_cmd(state["qemu_host"], state["qemu_port"], "INSPECT_HAM", state["agent_token"])
        except Exception as exc:
            raise HTTPException(status_code=503, detail=f"Live QNX QEMU target unreachable: {exc}") from exc
        if tree.get("ok") is False:
            err = tree.get("error", "inspect_ham_error")
            status_code = 401 if err == "unauthorized" else 502
            raise HTTPException(status_code=status_code, detail=f"QNX target agent error: {err}")
        return {
            "tree": tree,
            "exported_yaml": ham_tree_to_topology_yaml(tree),
        }

    @app.post("/api/live/inject", tags=["Live Target"], summary="Dispatch an authenticated chaos fault command to the live QNX 8.0 target")
    def api_live_inject(req: InjectRequest, request: Request) -> dict[str, Any]:
        _verify_origin_if_present(request, state["api_token"])
        _verify_api_token(request, state["api_token"])
        allowed = {
            "sigkill": "INJECT_SIGKILL",
            "sigsegv": "INJECT_SIGSEGV",
            "deadlock": "INJECT_DEADLOCK",
            "kill_ham": "INJECT_KILL_HAM",
            "raise_fault": "INJECT_RAISE_FAULT",
        }
        cmd = allowed.get(req.action)
        if cmd is None:
            raise HTTPException(status_code=400, detail=f"Unsupported live inject action: {req.action}")
        try:
            res = _send_live_agent_cmd(state["qemu_host"], state["qemu_port"], cmd, state["agent_token"])
        except Exception as exc:
            raise HTTPException(status_code=503, detail=f"Live QNX QEMU target unreachable: {exc}") from exc
        if res.get("ok") is False and res.get("error") == "unauthorized":
            raise HTTPException(status_code=401, detail="QNX target agent error: unauthorized")
        return res

    @app.post("/api/live/kill-entity", tags=["Live Target"], summary="Send SIGKILL to any /proc/ham discovered entity by name")
    def api_live_kill_entity(req: KillEntityRequest, request: Request) -> dict[str, Any]:
        _verify_origin_if_present(request, state["api_token"])
        _verify_api_token(request, state["api_token"])
        ename = req.entity_name
        if not _SAFE_ENTITY_RE.match(ename):
            raise HTTPException(status_code=400, detail="Invalid HAM entity name; allowed characters: [A-Za-z0-9_-].")
        try:
            res = _send_live_agent_cmd(
                state["qemu_host"],
                state["qemu_port"],
                f"KILL_ENTITY {ename}",
                state["agent_token"],
            )
        except Exception as exc:
            raise HTTPException(status_code=503, detail=f"Live QNX QEMU target unreachable: {exc}") from exc
        if res.get("ok") is False and res.get("error") == "unauthorized":
            raise HTTPException(status_code=401, detail="QNX target agent error: unauthorized")
        return res

    if web_dir.exists():
        app.mount("/static", StaticFiles(directory=str(web_dir)), name="static")

        @app.get("/", include_in_schema=False)
        def index() -> FileResponse:
            return FileResponse(str(web_dir / "index.html"))

    return app
