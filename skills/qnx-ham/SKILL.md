---
name: qnx-ham
description: "Audit, synthesize, scaffold, verify, and expose MCP tools for QNX OS 8.0 High Availability Manager (HAM) and FD-preserving HA-reopen topologies using QNX-HAM Studio."
---

# QNX-HAM Studio Agent Skill

Use this skill whenever an engineering task asks to design, validate, repair, scaffold, or verify a self-healing QNX OS 8.0 Resource Manager architecture using the native QNX High Availability Framework (`ham`, `libham`) and QNX-HAM Studio's Apache-2.0 FD-preserving `qnx_ha_client.h` (`open` + `dup2`) recovery pattern.

## Available Verified Commands

All commands run via `python -m qnx_ham_studio.cli` (or `qnx-ham` once installed with `pip install -e ./host`):

1. **Static SPOF Audit & Automated YAML Repair Patch**
   ```bash
   qnx-ham audit topologies/telemetry-ha.yaml --diff --junit audit-junit.xml
   ```
   - Checks all 12 QNX 8.0 HA rules (`HAM001`–`HAM012`): HAM Guardian mirroring, `<ha/ham.h>` `HAMHBEATMIN` (`>= 1000 ms`) heartbeat floor, low/high miss watermark consistency, `/dev/*` mount alignment, bounded restart escalation, and FD-preserving `use_ha_reopen` (`dup2`) client protection.
   - Exit code `0` means no blocking errors; exit code `1` fails CI with concrete QNX API citations and a unified diff patch.

2. **Generate Hardened QNX 8.0 C11 (`-lham` + `dup2` HA-reopen) Code Scaffold**
   ```bash
   qnx-ham generate topologies/telemetry-ha.yaml --out build/scaffold
   ```
   - Emits `ham_generated_config.h`, Resource Manager (`resmgr_attach` + `MsgReply` + `procmgr_ability` + `ham_attach_self` + `ham_heartbeat` + bounded fallback escalation), FD-preserving recovery client (`qnx_ha_reopen_fd` via `dup2`), hardened cross-compilation `Makefile` (`qcc -Vgcc_ntox86_64`, PIE/RELRO/stack-protector), and target launch script.

3. **Synthesize a Validated Topology from Natural Language**
   ```bash
   qnx-ham synthesize "Medical infusion flow sensor with 1000ms heartbeat and safe-hold escalation" -o topologies/custom.yaml
   ```
   - Works offline via deterministic rule synthesis and optionally via any HTTPS OpenAI-compatible API when `QNX_HAM_LLM_API_KEY` is set.

4. **Verify Proof-Test Evidence & SHA-256 Integrity Manifest**
   ```bash
   qnx-ham check-evidence evidence/qnx800-x86_64-qemu --junit proof-junit.xml --markdown proof-report.md
   ```
   - Validates recorded QNX 8.0 fault-injection runs (`SIGKILL`, `SIGSEGV`, heartbeat deadlock, crash-loop escalation, HAM-kill Guardian resurrection, `/proc` hygiene) AND verifies every file digest listed in `SHA256SUMS.txt`.

5. **Launch Interactive Workbench, MCP HTTP, & A2A Discovery Server**
   ```bash
   qnx-ham serve --mode replay --port 8080
   ```
   - Serves the Avionics Telemetry Console (`/`), `/llms.txt`, `/.well-known/agent.json`, `POST /mcp`, and `/openapi.json`.
   - Binding to non-loopback addresses requires `--api-token` (or `QNX_HAM_API_TOKEN`).

6. **Run Stdio Model Context Protocol (MCP) Server**
   ```bash
   qnx-ham mcp
   ```
   - Exposes `audit_topology`, `generate_scaffold`, `synthesize_topology`, and `get_proof_evidence` tools plus topology/evidence resources over newline-delimited JSON-RPC 2.0.

## Compliance Guardrail (Mandatory)
- NEVER emit, fabricate, or publish QNX RTOS performance latency benchmarks or OS-vs-OS timing comparisons (QNX Non-Commercial License v7 Section 4.6(i)).
- Report only functional application recovery evidence: faults injected, HAM conditions fired, restarts/escalations executed, FD-preserving `dup2` reopens, client crash counts, and `/proc` + `ConnectServerInfo()` FD leak counts.
