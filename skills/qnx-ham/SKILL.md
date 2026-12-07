---
name: qnx-ham
description: "Audit, synthesize, scaffold, and verify QNX OS 8.0 High Availability Manager (HAM) and libha topologies using QNX-HAM Studio."
---

# QNX-HAM Studio Agent Skill

Use this skill whenever an engineering task asks to design, validate, repair, scaffold, or verify a self-healing QNX OS 8.0 Resource Manager architecture using the native QNX High Availability Framework (`ham`, `libham`, `libha`).

## Available Verified Commands

All commands run via `python -m qnx_ham_studio.cli` (or `qnx-ham` once installed with `pip install -e ./host`):

1. **Static SPOF Audit & Automated YAML Repair Patch**
   ```bash
   qnx-ham audit topologies/telemetry-ha.yaml --diff --junit audit-junit.xml
   ```
   - Checks all 12 QNX 8.0 HA rules (`HAM001`–`HAM012`): HAM Guardian mirroring, heartbeat low/high watermark consistency, `/dev/*` mount alignment, bounded restart escalation, and `libha` (`ha_open`/`ha_reopen`) client protection.
   - Exit code `0` means no blocking errors; exit code `1` fails CI with concrete QNX API citations and a unified diff patch.

2. **Generate QNX 8.0 C11 (`-lham` / `-lha`) Code Scaffold**
   ```bash
   qnx-ham generate topologies/telemetry-ha.yaml --out build/scaffold
   ```
   - Emits `ham_generated_config.h`, Resource Manager (`ham_attach_self` + `ham_heartbeat` + `resmgr_attach`), recovery-aware client (`ha_open` + `ha_reopen`), cross-compilation `Makefile` (`qcc -Vgcc_ntox86_64`), and target launch script.

3. **Synthesize a Validated Topology from Natural Language**
   ```bash
   qnx-ham synthesize "Medical infusion flow sensor with 400ms heartbeat and safe-hold escalation" -o topologies/custom.yaml
   ```
   - Works offline via deterministic rule synthesis and optionally via any OpenAI-compatible API when `QNX_HAM_LLM_API_KEY` is set.

4. **Verify Proof-Test Evidence & Export CI Reports**
   ```bash
   qnx-ham check-evidence evidence/qnx800-x86_64-qemu --junit proof-junit.xml --markdown proof-report.md
   ```
   - Validates recorded QNX 8.0 fault-injection runs (`SIGKILL`, `SIGSEGV`, heartbeat deadlock, crash-loop escalation, HAM-kill Guardian resurrection, `/proc` hygiene) without publishing QNX OS performance benchmarks (compliant with QDL v7 Section 4.6(i)).

5. **Launch Interactive Workbench (Replay or Live QNX 8.0 QEMU)**
   ```bash
   qnx-ham serve --mode replay --port 8080
   ```

## Compliance Guardrail (Mandatory)
- NEVER emit, fabricate, or publish QNX RTOS performance latency benchmarks or OS-vs-OS timing comparisons.
- Report only functional application recovery evidence: faults injected, HAM conditions fired, restarts/escalations executed, `libha` transparent reopens, client crash counts, and `/proc` leak counts.
