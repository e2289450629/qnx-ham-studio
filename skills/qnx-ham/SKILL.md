---
name: qnx-ham
description: "Audit YAML topologies, scan QNX C/C++ source code (QNXC001-QNXC012), check mkqnximage/IFS files (QNXIMG001-QNXIMG006), introspect live /proc/ham trees, synthesize multi-entity & black-box scaffolds, verify 120-trial + 2-RM proofs, and expose MCP tools for QNX OS 8.0 High Availability Manager (HAM)."
---

# QNX-HAM Studio Agent Skill

Use this skill whenever an engineering task asks to design, scan, check IFS buildfiles, introspect `/proc/ham`, validate, repair, scaffold, or verify a self-healing QNX OS 8.0 Resource Manager architecture using the native QNX High Availability Framework (`ham`, `libham`, `/proc/ham`, native microkernel Pulses, `CONDSTATE`, `CONDRAISE`, `CONDABNORMALDEATH`) and QNX-HAM Studio's Apache-2.0 thread-safe FD-preserving `qnx_ha_client.h` (`open` + `dup2` + post-recovery callback) pattern.

## Available Verified Commands

All commands run via `python -m qnx_ham_studio.cli` (or `qnx-ham` once installed with `pip install -e ./host`):

1. **Static SPOF Audit & Automated YAML Repair Patch**
   ```bash
   qnx-ham audit topologies/telemetry-ha.yaml --diff --sarif audit.sarif --junit audit-junit.xml
   ```
   - Checks all 12 QNX 8.0 HA rules (`HAM001`–`HAM012`): HAM Guardian mirroring, `<ha/ham.h>` `HAMHBEATMIN` (`>= 1000 ms`) heartbeat floor, low/high miss watermark consistency, `/dev/*` mount alignment, bounded sliding-window restart escalation, and FD-preserving `use_ha_reopen` (`dup2`) client protection.
   - Exit code `0` means no blocking errors; exit code `1` fails CI with concrete QNX API citations, SARIF 2.1.0, JUnit XML, and a unified diff patch.

2. **12-Rule Static C/C++ QNX 8.0 HAM Anti-Pattern Scanner**
   ```bash
   qnx-ham scan target/src --strict --sarif target-scan.sarif --junit target-scan.xml
   qnx-ham scan examples/flawed_lidar_driver.c --sarif flawed.sarif
   ```
   - Scans arbitrary QNX C/C++ source trees (zero SDP required) against 12 QNX 8.0 rules (`QNXC001`–`QNXC012`): sub-`HAMHBEATMIN` intervals, `_IO_STAT` vs. `EEXIST` main-thread deadlock on `ham_action_waitfor()`, inverted miss thresholds, missing `CONDHBEATMISSEDHIGH` or `SIGKILL` action, missing `ham_action_fail_execute()`, unguarded `/dev/*` client loops, legacy QNX 7.1 `<ha/ha.h>` calls, dangling local stack buffers in `_RESMGR_PTR()` (`QNXC009`), `ham_action_restart()` after `procmgr_ability(PROCMGR_AOP_DENY | PROCMGR_AID_SPAWN)` (`QNXC010`), hardcoded Linux `/proc/<pid>/fd` paths (`QNXC011`), and `ChannelCreate(_NTO_CHF_PRIVATE)` blocking HAM pulses (`QNXC012`).

3. **6-Rule QNX 8.0 `mkqnximage` / IFS Buildfile Checker**
   ```bash
   qnx-ham check-image examples/valid_system_files.custom --strict --sarif image.sarif --junit image.xml
   qnx-ham check-image examples/flawed_system_files.custom
   ```
   - Audits `system_files.custom` snippets and `.build` IFS buildfiles against `QNXIMG001`–`QNXIMG006` (missing `libham.so.2`, missing `[type=link] libham.so`, missing `ham` or `hamctrl`, missing `waitfor /proc/ham`, or legacy QNX 7.1 `.so` references).

4. **Live `/proc/ham` Virtual Filesystem Introspection & Reverse YAML Export**
   ```bash
   qnx-ham inspect --qemu-host 127.0.0.1 --qemu-port 5555 --agent-token <token> --export-yaml discovered.yaml
   ```
   - Walks `/proc/ham/<entity>/<condition>/<action>` and `/proc/ham/.info` on any running QNX 8.0 target (including multi-RM deployments) and exports a ready-to-audit `ha-topology.yaml`.

5. **Generate Hardened Multi-Entity & Black-Box QNX 8.0 C11 Scaffolds**
   ```bash
   qnx-ham generate topologies/adas-multi-rm-ha.yaml --out build/adas-scaffold
   qnx-ham generate topologies/blackbox-external-ha.yaml --out build/blackbox-scaffold
   ```
   - Emits `ham_generated_config.h`, `qnx_ha_client.h`, per-entity Resource Manager `.c` files (`CLOCK_MONOTONIC` sliding-window budget + `procmgr_ability` + `MsgReply`), external HAM supervisors (`ham_attach()` / `ham_entity()` + `CONDABNORMALDEATH`) for `self_attach: false` third-party binaries, per-entity Safe-Fallback RM `.c` files, recovery-aware clients, dual-architecture `Makefile` (`qcc`), and launch script.

6. **Synthesize a Validated Multi-RM Topology from Natural Language**
   ```bash
   qnx-ham synthesize "UAV imu and gimbal with 3 restarts 20s window on rpi5" -o topologies/custom.yaml
   ```
   - Works offline via parameter-extracting deterministic synthesis (auto-clamping sub-1000 ms heartbeats to `HAMHBEATMIN`) and optionally via any HTTPS OpenAI-compatible API when `QNX_HAM_LLM_API_KEY` is set.

7. **Verify Proof-Test Evidence & SHA-256 Integrity Manifest**
   ```bash
   qnx-ham check-evidence evidence/qnx800-x86_64-qemu --junit proof-junit.xml --markdown proof-report.md
   ```
   - Validates recorded QNX 8.0 120-trial + 2-RM fault-injection runs AND verifies every digest in `SHA256SUMS.txt`.

8. **Run Live QNX OS 8.0 QEMU Proof Suite**
   ```bash
   qnx-ham run-proof --trials 10 --vm-dir ~/qnx-vm/qnx800-ham-qemu --out evidence/qnx800-x86_64-qemu
   ```
   - Boots a prepared QNX OS 8.0 QEMU guest, executes all 120 baseline/managed fault trials + 15 microkernel checks + 2-RM ADAS isolation proof, and writes a fresh `SHA256SUMS.txt`-sealed evidence bundle.

9. **Launch Interactive Workbench, MCP HTTP, & A2A Discovery Server**
   ```bash
   qnx-ham serve --mode replay --port 8080
   ```
   - Serves the Avionics Telemetry Console (`/`), `/llms.txt`, `/.well-known/agent.json`, `POST /mcp`, `/api/live/kill-entity`, `/api/check-image`, and `/openapi.json`.
   - Binding to non-loopback addresses requires `--api-token` (or `QNX_HAM_API_TOKEN`).

10. **Run Stdio Model Context Protocol (MCP) Server**
    ```bash
    qnx-ham mcp
    ```
    - Exposes `audit_topology`, `scan_c_source`, `check_qnx_image`, `generate_scaffold`, `synthesize_topology`, and `get_proof_evidence` tools plus topology/evidence resources over newline-delimited JSON-RPC 2.0.

11. **Export Zero-Backend Static GitHub Pages Workbench Demo**
    ```bash
    qnx-ham export-demo --out docs/demo
    ```
    - Generates a self-contained zero-backend static bundle (`index.html`, `app.js`, `styles.css`, `demo-data.json`, `.md`/`.xml` downloadable reports, `.nojekyll`) ready for GitHub Pages.

## Compliance Guardrail (Mandatory)
- NEVER emit, fabricate, or publish QNX RTOS performance latency benchmarks or OS-vs-OS timing comparisons (QNX Non-Commercial License v7 Section 4.6(i)).
- Report only functional application recovery evidence: faults injected, HAM conditions fired, native microkernel pulses received & wakeups triggered, recovery callbacks synced, restarts/escalations executed, multi-RM isolation, FD-preserving `dup2` reopens, client crash counts, and `/proc` + `ConnectServerInfo()` FD leak counts.
