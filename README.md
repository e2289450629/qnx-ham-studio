# QNX-HAM Studio

**Declarative High-Availability, Microkernel Self-Healing, and Chaos Verification Workbench for QNX OS 8.0**

Built on QNX OS 8.0's native High Availability Framework (`ham`, Guardian mirroring, `libham`) and microkernel Resource Manager isolation. Audit declarative `ha-topology.yaml` specs against 12 QNX 8.0 resilience rules, generate cross-compilable C11 code (`qcc`), inject real microkernel faults in QEMU (`SIGKILL`, `SIGSEGV`, heartbeat deadlocks, bounded crash-loop escalation, and killing `ham` itself), and verify zero-crash, FD-preserving client recovery with CI-ready JUnit XML and SHA-256 evidence manifests.

> **QNX Non-Commercial License v7 Section 4.6(i) Compliance:** All verification metrics in this repository report **functional application recovery outcomes** (PID transitions, HAM condition firings, fallback transitions, client crash counts, and microkernel open-FD counts via `ConnectServerInfo()`). No QNX OS performance benchmarks or cross-OS comparisons are measured or published.

![QNX-HAM Studio Workbench showing Guardian Promotion after SIGKILL on HAM](docs/assets/workbench-guardian-promotion.png)

<details>
<summary>More Workbench Screenshots (Safe Fallback Escalation, 12-Rule SPOF Auditor, 60-Trial Proof Matrix)</summary>

![Safe Fallback Escalation](docs/assets/workbench-safe-fallback.png)
![12-Rule QNX 8.0 SPOF Auditor](docs/assets/workbench-spof-auditor.png)
![60-Trial Verified Proof Matrix](docs/assets/workbench-proof-matrix.png)

</details>

---

## Key Capabilities

- **12-Rule QNX 8.0 Static SPOF Auditor (`qnx-ham audit`)**: Validates declarative `ha-topology.yaml` files before building a target image. Catches disabled HAM Guardian mirroring (`HAM001`), sub-`HAMHBEATMIN` (`< 1000 ms`) heartbeat intervals (`HAM002`), inverted low/high miss watermarks (`HAM004`), unmounted `/dev/*` paths (`HAM005`), missing FD-preserving client recovery (`HAM006`), unbounded crash loops (`HAM007`), and broken escalation targets (`HAM008`). Outputs CI exit codes (`0`/`1`), JUnit XML, and an automated unified diff repair patch.
- **QNX 8.0 C11 Scaffold Generator (`qnx-ham generate`)**: Emits ready-to-compile C11 Resource Manager (`ham_attach_self`, `ham_heartbeat`, `CONDDEATH`, `CONDHBEATMISSEDHIGH`, `ham_action_restart`, `ham_action_notify_signal`, `ham_action_waitfor`) and FD-preserving HA client source (`open` + `dup2`), cross-compilation `Makefile` (`qcc`), and target launch script.
- **Native QNX 8.0 Microkernel Target Suite (`target/`)**: Four zero-warning C11 binaries compiled for both **`gcc_ntox86_64` (QEMU)** and **`gcc_ntoaarch64le` (Raspberry Pi 5)** using QNX SDP 8.0 + `com.qnx.qnx800.target.os_services.ham`:
  - `aegis_sensor_rm`: Primary Resource Manager (`/dev/aegis/telemetry`) with worker-thread HAM registration (preventing the `_IO_STAT` vs. `EEXIST` circular wait on `ham_action_waitfor()`).
  - `aegis_fallback_ctl`: Deterministic zero-output `SAFE_FALLBACK` Resource Manager invoked automatically via `ham_action_execute()` when restart budgets are exhausted.
  - `aegis_ctrl_client`: Recovery-aware client built on our Apache-2.0 header-only `qnx_ha_client.h` (`dup2` FD-preserving reconnect for QNX 8.0 where legacy QNX 7.1 `libha` is absent).
  - `ham_studio_agent`: On-target microkernel auditor using `/proc/<pid>/as` (`DCMD_PROC_INFO`) and `ConnectServerInfo()` + TCP `:5555` fault-injection bridge.
- **Avionics Telemetry Console Web Workbench (`qnx-ham serve`)**: Dual-mode workbench supporting both **Live QNX 8.0 QEMU Control** and **Zero-SDP Offline Replay** of recorded 60-trial captures, live YAML SPOF auditing with one-click repair, C11 preview, and verification report export.
- **AI Resilience Architect & Agent Skill (`skills/qnx-ham/SKILL.md`)**: Deterministic offline natural-language-to-YAML topology synthesizer (plus optional OpenAI-compatible LLM integration via `QNX_HAM_LLM_API_KEY`) and a structured `SKILL.md` for AI coding agents.

---

## Architecture

```mermaid
flowchart LR
    subgraph Host["Host Machine (Windows / Linux / macOS)"]
        YAML["ha-topology.yaml"] --> CLI["qnx-ham CLI\n(audit / generate / synthesize / run-proof / serve)"]
        CLI --> GEN["Generated C11 + Makefile\n(qcc -lham)"]
        CLI --> CI["CI Gate\n(Exit 0/1 + JUnit XML + SHA-256)"]
        CLI <-->|"TCP :5555 or Recorded Replay"| UI["Avionics Telemetry Console\n(Topology + Chaos + Auditor + Proof)"]
    end

    subgraph Target["QNX OS 8.0.0 x86_64 (QEMU)"]
        PROCNTO["procnto-smp-instr\n(QNX Microkernel)"]
        HAM["/system/bin/ham\n(8 threads, /proc/ham)"]
        GUARD["ham Guardian Mirror\n(DCMD_HAM_GUARDATTACH)"]
        RM["aegis_sensor_rm\n(/dev/aegis/telemetry)\nham_attach_self + ham_heartbeat"]
        FB["aegis_fallback_ctl\n(/dev/aegis/telemetry)\nSAFE_FALLBACK zero-output"]
        CLI_T["aegis_ctrl_client\n(qnx_ha_client.h dup2 reopen)"]
        AGENT["ham_studio_agent\n(DCMD_PROC_INFO + ConnectServerInfo)"]

        HAM <-->|"Death Pulse"| GUARD
        HAM -->|"CONDDEATH / CONDHBEATMISSEDHIGH"| RM
        HAM -->|"ham_action_execute()"| FB
        CLI_T <-->|"devctl() IPC"| RM
        CLI_T -.->|"Transparent failover"| FB
        AGENT -->|"Inspect PIDs & FDs"| PROCNTO
    end

    CLI <-->|"QEMU hostfwd :5555"| AGENT
```

---

## Try It in 10 Seconds (No QNX License Required)

Judges and developers without QNX SDP 8.0 installed can run the full static auditor, C11 code generator, evidence verifier, and interactive Replay Workbench immediately on Python 3.10+:

```bash
git clone https://github.com/e2289450629/qnx-ham-studio.git
cd qnx-ham-studio
pip install -e "./host[dev]"

# 1. Verify a healthy QNX 8.0 HAM topology (exits 0)
qnx-ham audit topologies/telemetry-ha.yaml --strict

# 2. Catch 9 real SPOF / HAMHBEATMIN bugs and emit a repair diff (exits 1)
qnx-ham audit topologies/degraded-spof-bad.yaml --diff --write-repaired /tmp/repaired.yaml
qnx-ham audit /tmp/repaired.yaml --strict

# 3. Generate QNX 8.0 C11 source and Makefile
qnx-ham generate topologies/medical-infusion-ha.yaml --out /tmp/medical-qnx8

# 4. Verify the recorded 60-trial QNX 8.0 QEMU proof bundle
qnx-ham check-evidence evidence/qnx800-x86_64-qemu
pytest host/tests -v

# 5. Open the Avionics Telemetry Console Workbench in Recorded Replay mode
qnx-ham serve --mode replay --port 8080
# Browse to http://127.0.0.1:8080
```

---

## Build and Run on Real QNX OS 8.0 (QEMU)

- **QNX Version:** QNX Software Development Platform (SDP) `8.0.0` (Non-Commercial / QNX Everywhere)
- **Required QSC Package:** `com.qnx.qnx800.target.os_services.ham` (`0.0.2+`)
- **Toolchain:** `qcc` (GCC `12.2.0`), `gcc_ntox86_64` (QEMU) and `gcc_ntoaarch64le` (Raspberry Pi 5)
- **Target:** QNX OS 8.0.0 x86_64 QEMU image built with `mkqnximage`, booted via QEMU `11.1.0` (`-cpu max`)

### 1. Install QNX 8.0 HAM Package
```bash
qnxsoftwarecenter_clt \
  -myqnx.user "YOUR_EMAIL" -myqnx.password "YOUR_PASSWORD" \
  -destination "$QNX_BASE" \
  -installPackage com.qnx.qnx800.target.os_services.ham
```

### 2. Cross-Compile All 4 QNX 8.0 Target Binaries
```bash
# Source SDP 8.0 first (qnxsdp-env.sh on Linux/WSL or qnxsdp-env.bat on Windows)
make -C target                       # Builds target/build/gcc_ntox86_64/*
make -C target ARCH=gcc_ntoaarch64le # Optional ARM64 / Raspberry Pi 5 build
```

### 3. Build QEMU Image with `mkqnximage`
```bash
mkdir -p ~/qnx-vm/qnx800-ham-qemu && cd ~/qnx-vm/qnx800-ham-qemu
mkqnximage --type=qemu --arch=x86_64 --ssh-ident=none --hostname=qnx-ham-target
```
Add to `local/snippets/system_files.custom`:
```text
lib/libham.so.2=usr/lib/libham.so.2
[type=link] lib/libham.so=libham.so.2
bin/ham=usr/sbin/ham
bin/hamctrl=usr/sbin/hamctrl
bin/aegis_sensor_rm=/ABS/PATH/target/build/gcc_ntox86_64/aegis_sensor_rm
bin/aegis_fallback_ctl=/ABS/PATH/target/build/gcc_ntox86_64/aegis_fallback_ctl
bin/aegis_ctrl_client=/ABS/PATH/target/build/gcc_ntox86_64/aegis_ctrl_client
bin/ham_studio_agent=/ABS/PATH/target/build/gcc_ntox86_64/ham_studio_agent
```
Rebuild with `mkqnximage --build`, then execute the full 60-trial live verification harness:
```bash
qnx-ham run-proof --trials 10 --vm-dir ~/qnx-vm/qnx800-ham-qemu --out evidence/qnx800-x86_64-qemu
```

---

## 60-Trial QNX OS 8.0 Proof Results

*See [docs/PROOF_TESTS.md](docs/PROOF_TESTS.md) and [evidence/qnx800-x86_64-qemu/PROOF_REPORT.md](evidence/qnx800-x86_64-qemu/PROOF_REPORT.md) for raw QEMU console logs, `/tmp/ham.log`, JUnit XML, and `SHA256SUMS.txt`.*

### Verified Summary Matrix (`QNX qnx-ham-target 8.0.0 x86_64` in QEMU)

| Scenario | Trials | Unguarded Baseline Failures | QNX-HAM Managed Passed | Client Crashes | Orphan FDs / Processes | QNX 8.0 Mechanism Verified |
|---|---:|---:|---:|---:|---:|---|
| `sigkill_resmgr` | 10 | 10/10 | **10/10** | 0 | 0 | `CONDDEATH` -> `ham_action_restart()` + `qnx_ha_reopen(dup2)` |
| `sigsegv_resmgr` | 10 | 10/10 | **10/10** | 0 | 0 | `DCMD_AEGIS_TRIGGER_SEGV` -> `CONDDEATH` -> `ham_action_restart()` |
| `heartbeat_deadlock` | 10 | 10/10 | **10/10** | 0 | 0 | `ham_heartbeat()` freeze -> `CONDHBEATMISSEDHIGH` -> `ham_action_notify_signal(SIGKILL)` |
| `crash_loop_escalation` | 10 | 10/10 | **10/10** | 0 | 0 | `ham_entity_condition_state()` + `ham_action_execute(aegis_fallback_ctl)` -> zero-output `SAFE_FALLBACK` |
| `kill_ham_guardian` | 10 | 10/10 | **10/10** | 0 | 0 | `SIGKILL` on `/system/bin/ham` -> Guardian promotes to HAM + spawns new Guardian + recovers RM |
| `procfs_hygiene_audit` | 10 | 10/10 | **10/10** | 0 | 0 | `/proc/<pid>/as` (`DCMD_PROC_INFO`) + `ConnectServerInfo()` confirm constant `4` client FDs, `0` orphans |
| **Total** | **60** | **60/60 failed** | **60/60 passed** | **0** | **0** | Cryptographically hashed in `evidence/qnx800-x86_64-qemu/SHA256SUMS.txt` |

### Real QNX OS 8.0 `/tmp/ham.log` Excerpt (Captured from Live QEMU Run)

```text
33.109341572s: Ham: Entity aegis_sensor_rm missed heartbeat: severity low
34.209462788s: Ham: Entity aegis_sensor_rm missed heartbeat: severity high
34.210483779s: User: aegis_sensor_rm/on_hb_missed_high/log_hb_miss: CONDHBEATMISSEDHIGH detected; terminating frozen Resource Manager via SIGKILL
34.210701642s: Ham: Notify signal signum/code/value:9/0/0 to pid: 1314834
34.212304779s: Ham: Entity "aegis_sensor_rm" with pid: 1314834 died
34.215378601s: Ham: Restarted: /system/bin/aegis_sensor_rm -p /dev/aegis/telemetry -i 1000 -l 1 -h 2 -m 50 -f /system/bin/aegis_fallback_ctl
34.215546201s: Ham: Waiting for /dev/aegis/telemetry for 5000 milliseconds
...
15.859741549s: Ham: Entity "aegis_sensor_rm" with pid: 1806354 died
15.860537265s: User: aegis_sensor_rm/on_death/log_escalate: Restart budget exhausted; escalating to safe fallback
15.860716122s: Ham: Executing: /system/bin/aegis_fallback_ctl -p /dev/aegis/telemetry
15.863827783s: Ham: Waiting for /dev/aegis/telemetry for 5000 milliseconds
```

And across all 10 `kill_ham_guardian` trials, killing HAM itself relayed supervision continuously across Guardian promotions (`1884162 -> 1892372 -> 1933314 -> 1945620 -> 1953794 -> 1962004 -> 1970178 -> 1978388 -> 1986562 -> 1994772 -> 2002946`), with every promoted HAM immediately restarting a freshly killed Resource Manager while `aegis_ctrl_client` remained alive with `orig_fd == cur_fd == 3` and `fds == 4`.

---

## Where QNX Shows (Reviewer Evidence Map)

| File | Native QNX OS 8.0 APIs & Artifacts |
|---|---|
| `target/src/aegis_sensor_rm.c` | `<ha/ham.h>` (`HAMHBEATMIN`, `ham_connect`, `ham_attach_self`, `ham_heartbeat`, `ham_condition(CONDDEATH \| CONDHBEATMISSEDHIGH)`, `ham_action_restart`, `ham_action_execute`, `ham_action_waitfor`, `ham_action_notify_signal`, `ham_action_notify_pulse`, `ham_action_fail_execute`, `ham_action_log`, `ham_entity_condition_state`) + `<sys/iofunc.h>` / `<sys/dispatch.h>` (`dispatch_create`, `resmgr_attach`, `iofunc_func_init`, `io_read`, `io_devctl`, `dispatch_block`) |
| `target/src/aegis_fallback_ctl.c` | Native QNX Resource Manager (`resmgr_attach`, `iofunc_devctl_default`) spawned via `ham_action_execute()` onto `/dev/aegis/telemetry` for deterministic zero-output safe hold |
| `target/include/qnx_ha_client.h` & `target/src/aegis_ctrl_client.c` | Native `devctl()` (`DCMD_AEGIS_GET_FRAME`) with FD-preserving `open()` + `dup2()` transparent recovery across Resource Manager restarts and safe-mode failovers |
| `target/src/ham_studio_agent.c` | `<sys/procfs.h>` (`DCMD_PROC_INFO` on `/proc/<pid>/as`), `<sys/neutrino.h>` (`ConnectServerInfo()` native microkernel FD audit), `/proc/ham` mount inspection, and HAM Daemon vs. Guardian thread-count separation |
| `host/qnx_ham_studio/auditor.py` | 12 static rules grounded in QNX 8.0 `<ha/ham.h>` (`HAMHBEATMIN = 1000 ms`, `DCMD_HAM_GUARDATTACH`, `CONDHBEATMISSEDHIGH`, `resmgr_attach` mount conventions) |
| `codelab/self-healing-resource-managers-qnx8/` | Step-by-step QNX Codelab following `qnx/codelabs` metadata & `claat` structure |

---

## Companion Codelab & AI Agent Skill

- **QNX Codelab:** [codelab/self-healing-resource-managers-qnx8/self-healing-resource-managers-qnx8.md](codelab/self-healing-resource-managers-qnx8/self-healing-resource-managers-qnx8.md) (prepared for `github.com/qnx/codelabs` PR).
- **AI Agent Skill:** [skills/qnx-ham/SKILL.md](skills/qnx-ham/SKILL.md) exposes verified `qnx-ham` CLI commands to Claude Code, Codex, and Antigravity agents.

## License

Apache License 2.0 - see [LICENSE](LICENSE).
