---
name: qnx-ham
description: "Audit YAML topologies, scan QNX C/C++ source code, introspect live /proc/ham trees, synthesize multi-entity scaffolds, verify 120-trial proofs, and expose MCP tools for QNX OS 8.0 High Availability Manager (HAM)."
---

# QNX-HAM Studio Agent Skill

Use this skill whenever an engineering task asks to design, scan, introspect, validate, repair, scaffold, or verify a self-healing QNX OS 8.0 Resource Manager architecture using the native QNX High Availability Framework (`ham`, `libham`, `/proc/ham`, native microkernel Pulses) and QNX-HAM Studio's Apache-2.0 thread-safe FD-preserving `qnx_ha_client.h` (`open` + `dup2` + post-recovery callback) pattern.

## Available Verified Commands

All commands run via `python -m qnx_ham_studio.cli` (or `qnx-ham` once installed with `pip install -e ./host`):

1. **Static SPOF Audit & Automated YAML Repair Patch**
   ```bash
   qnx-ham audit topologies/telemetry-ha.yaml --diff --junit audit-junit.xml
   ```
   - Checks all 12 QNX 8.0 HA rules (`HAM001`–`HAM012`): HAM Guardian mirroring, `<ha/ham.h>` `HAMHBEATMIN` (`>= 1000 ms`) heartbeat floor, low/high miss watermark consistency, `/dev/*` mount alignment, bounded sliding-window restart escalation, and FD-preserving `use_ha_reopen` (`dup2`) client protection.
   - Exit code `0` means no blocking errors; exit code `1` fails CI with concrete QNX API citations and a unified diff patch.

2. **Static C/C++ QNX 8.0 HAM Anti-Pattern Scanner**
   ```bash
   qnx-ham scan target/src --strict
   qnx-ham scan examples/flawed_lidar_driver.c
   ```
   - Scans arbitrary QNX C/C++ source trees (zero SDP required) against 8 QNX 8.0 rules (`QNXC001`–`QNXC008`): sub-`HAMHBEATMIN` intervals, `_IO_STAT` vs. `EEXIST` main-thread deadlock on `ham_action_waitfor()`, inverted miss thresholds, missing `CONDHBEATMISSEDHIGH` or `SIGKILL` action, missing `ham_action_fail_execute()`, unguarded `/dev/*` client loops, and legacy QNX 7.1 `<ha/ha.h>` calls.

3. **Live `/proc/ham` Virtual Filesystem Introspection & Reverse YAML Export**
   ```bash
   qnx-ham inspect --qemu-host 127.0.0.1 --qemu-port 5555 --agent-token <token> --export-yaml discovered.yaml
   ```
   - Walks `/proc/ham/<entity>/<condition>/<action>` and `/proc/ham/.info` on any running QNX 8.0 target and exports a ready-to-audit `ha-topology.yaml`.

4. **Generate Hardened Multi-Entity QNX 8.0 C11 (`-lham` + `qnx_ha_client.h`) Scaffold**
   ```bash
   qnx-ham generate topologies/adas-multi-rm-ha.yaml --out build/scaffold
   ```
   - Emits `ham_generated_config.h`, `qnx_ha_client.h`, per-entity Resource Manager `.c` files (`CLOCK_MONOTONIC` sliding-window budget + `procmgr_ability` + `MsgReply`), per-entity Safe-Fallback RM `.c` files, recovery-aware client `.c` files (`qnx_ha_set_recovery_cb` + `qnx_ha_read`), cross-compilation `Makefile` (`qcc`, PIE/RELRO/stack-protector), and launch script.

5. **Synthesize a Validated Multi-RM Topology from Natural Language**
   ```bash
   qnx-ham synthesize "UAV imu and gimbal with 3 restarts 20s window on rpi5" -o topologies/custom.yaml
   ```
   - Works offline via parameter-extracting deterministic synthesis (auto-clamping sub-1000 ms heartbeats to `HAMHBEATMIN`) and optionally via any HTTPS OpenAI-compatible API when `QNX_HAM_LLM_API_KEY` is set.

6. **Verify Proof-Test Evidence & SHA-256 Integrity Manifest**
   ```bash
   qnx-ham check-evidence evidence/qnx800-x86_64-qemu --junit proof-junit.xml --markdown proof-report.md
   ```
   - Validates recorded QNX 8.0 fault-injection runs (`SIGKILL`, `SIGSEGV`, heartbeat deadlock, sliding-window escalation, HAM-kill Guardian resurrection, `/proc` + `ConnectServerInfo()` FD hygiene vs. naive FD-leak baseline) AND verifies every digest in `SHA256SUMS.txt`.

7. **Launch Interactive Workbench, MCP HTTP, & A2A Discovery Server**
   ```bash
   qnx-ham serve --mode replay --port 8080
   ```
   - Serves the Avionics Telemetry Console (`/`), `/llms.txt`, `/.well-known/agent.json`, `POST /mcp`, and `/openapi.json`.
   - Binding to non-loopback addresses requires `--api-token` (or `QNX_HAM_API_TOKEN`).

8. **Run Stdio Model Context Protocol (MCP) Server**
   ```bash
   qnx-ham mcp
   ```
   - Exposes `audit_topology`, `scan_c_source`, `generate_scaffold`, `synthesize_topology`, and `get_proof_evidence` tools plus topology/evidence resources over newline-delimited JSON-RPC 2.0.

## Compliance Guardrail (Mandatory)
- NEVER emit, fabricate, or publish QNX RTOS performance latency benchmarks or OS-vs-OS timing comparisons (QNX Non-Commercial License v7 Section 4.6(i)).
- Report only functional application recovery evidence: faults injected, HAM conditions fired, native microkernel pulses received, recovery callbacks synced, restarts/escalations executed, FD-preserving `dup2` reopens, client crash counts, and `/proc` + `ConnectServerInfo()` FD leak counts.
