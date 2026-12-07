"""FastAPI dual-mode (Live QNX 8.0 QEMU + Offline Recorded Replay) Workbench server."""

from __future__ import annotations

import json
import socket
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Response
from fastapi.responses import FileResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from .ai_advisor import explain_audit_report, synthesize_topology_from_prompt
from .auditor import audit_topology
from .codegen import (
    generate_client_scaffold,
    generate_config_header,
    generate_launch_script,
    generate_makefile,
    generate_resmgr_scaffold,
)
from .reports import audit_to_junit_xml, proof_to_junit_xml, proof_to_markdown
from .schema import load_topology_text


class AuditRequest(BaseModel):
    yaml_text: str


class SynthesizeRequest(BaseModel):
    prompt: str


class InjectRequest(BaseModel):
    action: str


def _send_live_agent_cmd(host: str, port: int, cmd: str) -> dict[str, Any]:
    with socket.create_connection((host, port), timeout=4.0) as sock:
        sock.sendall((cmd.strip() + "\n").encode("utf-8"))
        chunks: list[bytes] = []
        while True:
            part = sock.recv(4096)
            if not part:
                break
            chunks.append(part)
        raw = b"".join(chunks).decode("utf-8", errors="replace").strip()
        if not raw:
            raise RuntimeError("Empty response from QNX target agent.")
        return json.loads(raw)


def create_app(
    repo_root: Path | None = None,
    mode: str = "replay",
    qemu_host: str = "127.0.0.1",
    qemu_port: int = 5555,
) -> FastAPI:
    root = (repo_root or Path(__file__).resolve().parents[2]).resolve()
    web_dir = root / "web"
    topo_dir = root / "topologies"
    evidence_dir = root / "evidence" / "qnx800-x86_64-qemu"

    app = FastAPI(title="QNX-HAM Studio Workbench", version="1.0.0")
    state: dict[str, Any] = {
        "mode": mode,
        "qemu_host": qemu_host,
        "qemu_port": qemu_port,
    }

    def _load_json_safe(path: Path, default: Any) -> Any:
        if path.exists():
            return json.loads(path.read_text(encoding="utf-8"))
        return default

    @app.get("/api/health")
    def api_health() -> dict[str, Any]:
        live_reachable = False
        try:
            _send_live_agent_cmd(state["qemu_host"], state["qemu_port"], "STATUS")
            live_reachable = True
        except Exception:
            live_reachable = False
        return {
            "status": "ok",
            "mode": state["mode"],
            "live_reachable": live_reachable,
            "evidence_present": (evidence_dir / "proof_summary.json").exists(),
        }

    @app.get("/api/topologies")
    def api_list_topologies() -> dict[str, Any]:
        items = []
        if topo_dir.exists():
            for p in sorted(topo_dir.glob("*.yaml")):
                items.append({"name": p.name, "yaml_text": p.read_text(encoding="utf-8")})
        return {"topologies": items}

    @app.post("/api/audit")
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
            "junit_xml": audit_to_junit_xml(report),
        }

    @app.post("/api/generate")
    def api_generate(req: AuditRequest) -> dict[str, Any]:
        try:
            spec = load_topology_text(req.yaml_text)
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"Invalid YAML topology: {exc}") from exc
        rm_id = next((e.id for e in spec.entities if e.kind == "resource_manager"), spec.entities[0].id)
        cli_id = spec.clients[0].id if spec.clients else "aegis_ctrl_client"
        return {
            "topology": spec.metadata.name,
            "files": {
                "ham_generated_config.h": generate_config_header(spec),
                f"{rm_id}.c": generate_resmgr_scaffold(spec),
                f"{cli_id}.c": generate_client_scaffold(spec),
                "Makefile": generate_makefile(spec),
                "launch_qnx_ham.sh": generate_launch_script(spec),
            },
        }

    @app.post("/api/synthesize")
    def api_synthesize(req: SynthesizeRequest) -> dict[str, Any]:
        if not req.prompt.strip():
            raise HTTPException(status_code=400, detail="Prompt must not be empty.")
        return synthesize_topology_from_prompt(req.prompt)

    @app.get("/api/evidence")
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
        return {
            "summary": summary,
            "timeline": timeline,
            "ham_log": ham_log,
            "sha256_manifest": manifest,
        }

    @app.get("/api/evidence/report.md")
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

    @app.get("/api/evidence/junit.xml")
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

    @app.get("/api/live/status")
    def api_live_status() -> dict[str, Any]:
        try:
            return _send_live_agent_cmd(state["qemu_host"], state["qemu_port"], "STATUS")
        except Exception as exc:
            raise HTTPException(status_code=503, detail=f"Live QNX QEMU target unreachable: {exc}") from exc

    @app.post("/api/live/inject")
    def api_live_inject(req: InjectRequest) -> dict[str, Any]:
        allowed = {
            "sigkill": "INJECT_SIGKILL",
            "sigsegv": "INJECT_SIGSEGV",
            "deadlock": "INJECT_DEADLOCK",
            "kill_ham": "INJECT_KILL_HAM",
        }
        cmd = allowed.get(req.action)
        if cmd is None:
            raise HTTPException(status_code=400, detail=f"Unsupported live inject action: {req.action}")
        try:
            return _send_live_agent_cmd(state["qemu_host"], state["qemu_port"], cmd)
        except Exception as exc:
            raise HTTPException(status_code=503, detail=f"Live QNX QEMU target unreachable: {exc}") from exc

    if web_dir.exists():
        app.mount("/static", StaticFiles(directory=str(web_dir)), name="static")

        @app.get("/")
        def index() -> FileResponse:
            return FileResponse(str(web_dir / "index.html"))

    return app
