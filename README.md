# QNX-HAM Studio

**Declarative High-Availability, Microkernel Self-Healing, QNX C/C++ Anti-Pattern Scanner, `/proc/ham` Introspection, and Chaos Verification Workbench for QNX OS 8.0**

Built natively on QNX OS 8.0's High Availability Framework (`ham`, Guardian mirroring, `libham`, `/proc/ham`, native microkernel Pulses) and microkernel Resource Manager isolation. Audit declarative `ha-topology.yaml` specs against 12 QNX 8.0 resilience rules, static-scan real QNX C/C++ driver source trees (`qnx-ham scan`), introspect live `/proc/ham` virtual filesystems on any QNX 8.0 target (`qnx-ham inspect --export-yaml`), generate multi-entity cross-compilable C11 projects (`qcc`), inject real microkernel faults in QEMU (`SIGKILL`, `SIGSEGV`, heartbeat deadlocks, sliding-window crash-loop escalation, and killing `ham` itself), and verify zero-crash, stateful FD-preserving client recovery with CI-ready JUnit XML and SHA-256 evidence manifests.

> **QNX Non-Commercial License v7 Section 4.6(i) Compliance:** All verification metrics in this repository report **functional application recovery outcomes** (PID transitions, HAM condition firings, native microkernel pulse deliveries, recovery callback state syncs, fallback transitions, client crash counts, and microkernel open-FD counts via `ConnectServerInfo()`). No QNX OS performance benchmarks or cross-OS comparisons are measured or published.

![QNX-HAM Studio Workbench showing Guardian Promotion, Native HAM Pulses, and 120-Trial Functional Proof](docs/assets/workbench-guardian-promotion.png)

<details>
<summary>More Workbench Screenshots (Dynamic YAML SPOF Graph, C/C++ Anti-Pattern Scanner, Safe Fallback Escalation, 120-Trial Proof Matrix)</summary>

![Dynamic YAML SPOF Graph and 12-Rule Auditor](docs/assets/workbench-spof-auditor.png)
![QNX 8.0 C/C++ HAM Anti-Pattern Scanner and Multi-RM ADAS Graph](docs/assets/workbench-c-scanner.png)
![Sliding-Window Safe Fallback Escalation](docs/assets/workbench-safe-fallback.png)
![120-Trial Verified Proof Matrix and 11 Live Microkernel Checks](docs/assets/workbench-proof-matrix.png)

</details>

---

## Key Capabilities

- **Static QNX 8.0 C/C++ Anti-Pattern Scanner (`qnx-ham scan`)**: Scans arbitrary QNX C/C++ driver and client source trees (zero SDP required) against 8 real QNX OS 8.0 rules (`QNXC001`–`QNXC008`): sub-`HAMHBEATMIN` (`< 1000 ms`) heartbeat intervals, `_IO_STAT` vs. `EEXIST` main-thread circular deadlocks on `ham_action_waitfor()`, inverted miss thresholds (`hpdl >= hpdh`), missing `CONDHBEATMISSEDHIGH` or `SIGKILL` action, missing `ham_action_fail_execute()`, unguarded `/dev/*` client loops, and deprecated QNX 7.1 `<ha/ha.h>` / `ha_open()` calls.
- **Live `/proc/ham` Virtual Filesystem Introspection (`qnx-ham inspect`)**: Walks QNX's native `/proc/ham/<entity>/<condition>/<action>` tree and `.info` metadata (`HeartBeat Period`, `HB Low/High Mark`, `Num Restarts`, `HeartBeat State`) on **any** running QNX 8.0 target — zero hardcoding to demo binaries — and reverse-exports an auditable `ha-topology.yaml` (`--export-yaml`).
- **12-Rule QNX 8.0 Static SPOF Auditor & Dynamic Topology Graph (`qnx-ham audit`)**: Validates declarative multi-RM `ha-topology.yaml` files before building a target image (`HAM001`–`HAM012`), overlays inline SPOF badges directly onto the interactive SVG topology graph, and emits CI exit codes (`0`/`1`), JUnit XML, and an automated unified diff repair patch.
- **Multi-Entity QNX 8.0 C11 Scaffold Generator & Smart Synthesizer (`qnx-ham generate` / `synthesize`)**: Emits complete, zero-warning `qcc` projects for single- and multi-Resource-Manager topologies (e.g., `topologies/adas-multi-rm-ha.yaml`): per-entity Resource Manager `.c` files (`CLOCK_MONOTONIC` sliding-window restart budget + `procmgr_ability()` + `MsgReply()`), per-entity Safe-Fallback RM `.c` files, bundled Apache-2.0 `qnx_ha_client.h`, recovery-aware clients (`qnx_ha_set_recovery_cb()`), dual-architecture `Makefile`, and target launch script.
- **Production-Grade QNX 8.0 `libha` Replacement (`target/include/qnx_ha_client.h`)**: QNX SDP 8.0 ships `libham` without legacy QNX 7.1 `libha`. Our Apache-2.0 header-only library provides `pthread_mutex_t` thread safety, FD-preserving `open()` + `dup2()` recovery, `ha_attach()`-style post-recovery callbacks (`qnx_ha_set_recovery_cb()`), wrappers for `devctl()`, `read()`, `write()`, and native `MsgSend()`, and a standalone QNX 8.0 C unit test (`target/tests/test_qnx_ha_client.c`).
- **Native QNX 8.0 Microkernel Target Suite (`target/`)**: Five zero-warning, hardened C11 binaries (`-D_FORTIFY_SOURCE=2 -fstack-protector-strong -fPIE -pie -Wl,-z,relro,-z,now`) compiled for both **`gcc_ntox86_64` (QEMU)** and **`gcc_ntoaarch64le` (Raspberry Pi 5)**:
  - `aegis_sensor_rm`: Primary Resource Manager (`/dev/aegis/telemetry`, mode `0660`) with `CLOCK_MONOTONIC` sliding-window restart budgeting (`-m` / `-w`), worker-thread `ham_attach_self()` + `ham_heartbeat()`, zero-trust `ConnectClientInfoExt()` caller-PID validation on `DCMD_AEGIS_SUBSCRIBE_PULSE`, stateful `DCMD_AEGIS_SET_CONFIG`, `procmgr_ability()` spawn/fork denial, and opt-in `-F` chaos `devctl()` gating.
  - `aegis_fallback_ctl`: Deterministic zero-output `SAFE_FALLBACK` Resource Manager invoked automatically via `ham_action_execute()` when sliding-window restart budgets exhaust, locked down via `procmgr_ability()` (`PROCMGR_AID_SPAWN` / `FORK` / `PATHSPACE` denied).
  - `aegis_ctrl_client`: Event-driven client combining `ChannelCreate(0)` + `MsgReceivePulse()` (receiving native HAM microkernel Pulses `AEGIS_PULSE_RM_DEATH`, `AEGIS_PULSE_HB_MISSED`, `AEGIS_PULSE_ESCALATED`) with `qnx_ha_client.h` (`dup2` FD preservation + recovery callback re-syncing `config_gain=250`), plus `-U` unguarded and `-L` naive FD-leak baseline modes.
  - `ham_studio_agent`: On-target microkernel auditor using `/proc/<pid>/as` (`DCMD_PROC_INFO`), `ConnectServerInfo()` open-FD inspection, live `/proc/ham` tree introspection (`INSPECT_HAM`), and constant-time token-authenticated TCP `:5555` chaos bridge (`-k` / `QNX_HAM_AGENT_TOKEN`).
  - `test_qnx_ha_client`: Standalone on-target unit test verifying errno classification, `dup2` FD invariance, recovery callbacks, and concurrent thread-safe reopens.
- **Avionics Telemetry Console Workbench & Agent Discovery (`qnx-ham serve` / `qnx-ham mcp`)**: Dual-mode web console (**Live QNX 8.0 QEMU** + **Zero-SDP Offline Replay**) with Runtime + Dynamic YAML SVG views, browser C/C++ scanner, `/proc/ham` tree importer, CSP/security headers, `/llms.txt`, `/.well-known/agent.json` (A2A), and JSON-RPC 2.0 **MCP** (`POST /mcp` & `qnx-ham mcp` stdio).

---

## Architecture

```mermaid
flowchart LR
    subgraph Host["Host Machine (Windows / Linux / macOS)"]
        SRC["Real QNX C/C++ Repo"] --> SCAN["qnx-ham scan\n(QNXC001-QNXC008)"]
        YAML["ha-topology.yaml"] --> CLI["qnx-ham CLI\n(audit / generate / synthesize / inspect / run-proof / serve)"]
        CLI --> GEN["Multi-Entity C11 + qnx_ha_client.h + Makefile\n(qcc -lham)"]
        CLI --> CI["CI Gate\n(Exit 0/1 + JUnit XML + SHA-256)"]
        CLI <-->|"TCP :5555 or Recorded Replay"| UI["Avionics Telemetry Console\n(Dynamic SVG + C Scan + /proc/ham + Proof)"]
    end

    subgraph Target["QNX OS 8.0.0 x86_64 (QEMU)"]
        PROCNTO["procnto-smp-instr\n(QNX Microkernel)"]
        HAM["/system/bin/ham\n(8 threads, /proc/ham)"]
        GUARD["ham Guardian Mirror\n(DCMD_HAM_GUARDATTACH)"]
        RM["aegis_sensor_rm\n(/dev/aegis/telemetry)\nSliding-Window + libham"]
        FB["aegis_fallback_ctl\n(/dev/aegis/telemetry)\nSAFE_FALLBACK zero-output"]
        CLI_T["aegis_ctrl_client\n(ChannelCreate Pulse RX +\nqnx_ha_client.h dup2 + CB)"]
        AGENT["ham_studio_agent\n(DCMD_PROC_INFO + ConnectServerInfo\n+ /proc/ham INSPECT_HAM)"]

        HAM <-->|"Death Pulse"| GUARD
        HAM -->|"CONDDEATH / CONDHBEATMISSEDHIGH"| RM
        HAM -->|"ham_action_execute()"| FB
        HAM -->|"ham_action_notify_pulse()"| CLI_T
        CLI_T <-->|"devctl() IPC + SET_CONFIG"| RM
        CLI_T -.->|"Transparent failover"| FB
        AGENT -->|"Inspect PIDs, FDs & /proc/ham"| PROCNTO
    end

    CLI <-->|"QEMU hostfwd :5555 (Auth Token)"| AGENT
```

---

## Try It in 10 Seconds (No QNX License Required)

Judges and developers without QNX SDP 8.0 installed can run the C/C++ anti-pattern scanner, static YAML auditor, multi-entity C11 generator, evidence verifier, and interactive Replay Workbench immediately on Python 3.10+:

```bash
git clone https://github.com/e2289450629/qnx-ham-studio.git
cd qnx-ham-studio
pip install -e "./host[dev]"

# 1. Static-scan real QNX C source code (target/src passes 0 errors; flawed LiDAR driver catches 6 bugs)
qnx-ham scan target/src --strict
qnx-ham scan examples/flawed_lidar_driver.c

# 2. Catch 9 YAML SPOF / HAMHBEATMIN bugs and emit a repair diff (exits 1 -> repaired exits 0)
qnx-ham audit topologies/degraded-spof-bad.yaml --diff --write-repaired /tmp/repaired.yaml
qnx-ham audit /tmp/repaired.yaml --strict

# 3. Generate a complete multi-Resource-Manager QNX 8.0 C11 project (6 binaries + qnx_ha_client.h + Makefile)
qnx-ham generate topologies/adas-multi-rm-ha.yaml --out /tmp/adas-qnx8
qnx-ham scan /tmp/adas-qnx8 --strict

# 4. Verify the 120-trial QNX 8.0 QEMU proof bundle and SHA-256 manifest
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

### 2. Cross-Compile All 5 QNX 8.0 Target Binaries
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
bin/test_qnx_ha_client=/ABS/PATH/target/build/gcc_ntox86_64/test_qnx_ha_client
```
Rebuild with `mkqnximage --build`, then execute the full 120-trial live verification harness (or introspect `/proc/ham` live):
```bash
qnx-ham run-proof --trials 10 --vm-dir ~/qnx-vm/qnx800-ham-qemu --out evidence/qnx800-x86_64-qemu
qnx-ham inspect --qemu-host 127.0.0.1 --qemu-port 5555 --agent-token qnx-demo-token --export-yaml discovered.yaml
```

---

## 120-Trial QNX OS 8.0 Proof Results (60 Baseline + 60 Managed)

*See [docs/PROOF_TESTS.md](docs/PROOF_TESTS.md) and [evidence/qnx800-x86_64-qemu/PROOF_REPORT.md](evidence/qnx800-x86_64-qemu/PROOF_REPORT.md) for raw QEMU console logs, `/tmp/ham.log`, live `/proc/ham` tree (`ham_tree.json`), JUnit XML, and `SHA256SUMS.txt`.*

### Verified Summary Matrix (`QNX qnx-ham-target 8.0.0 x86_64` in QEMU)

| Scenario | Trials | Unguarded / Leak Baseline | QNX-HAM Managed Passed | Client Crashes | Orphan FDs / Processes | QNX 8.0 Mechanism Verified |
|---|---:|---:|---:|---:|---:|---|
| `sigkill_resmgr` | 10 | 10/10 failed | **10/10** | 0 | 0 | `CONDDEATH` -> `ham_action_restart()` + native Pulse (`code=10`) + `qnx_ha_reopen(dup2 + CB gain=250)` |
| `sigsegv_resmgr` | 10 | 10/10 failed | **10/10** | 0 | 0 | `DCMD_AEGIS_TRIGGER_SEGV` -> `CONDDEATH` -> `ham_action_restart()` + Pulse + CB |
| `heartbeat_deadlock` | 10 | 10/10 failed | **10/10** | 0 | 0 | `ham_heartbeat()` freeze -> `CONDHBEATMISSEDHIGH` (`code=11` + `SIGKILL`) -> `CONDDEATH` (`code=10`) -> restart |
| `crash_loop_escalation` | 10 | 10/10 failed | **10/10** | 0 | 0 | `CLOCK_MONOTONIC` sliding window + `ham_action_execute(aegis_fallback_ctl)` + Pulse (`code=12`) -> `SAFE_FALLBACK` |
| `kill_ham_guardian` | 10 | 10/10 failed | **10/10** | 0 | 0 | `SIGKILL` on `/system/bin/ham` -> Guardian promotes to HAM + spawns new Guardian + recovers RM |
| `procfs_hygiene_audit` | 10 | **10/10 leaked (`4 -> 14 FDs`)** | **10/10 (`4` FDs)** | 0 | 0 | `ConnectServerInfo()` proves `qnx_ha_client.h` (`dup2`) stays constant `4` FDs vs. naive `-L` leak `4 -> 14` |
| **Total** | **60** | **60/60 failed/leaked** | **60/60 passed** | **0** | **0** | Cryptographically sealed in `evidence/qnx800-x86_64-qemu/SHA256SUMS.txt` |

### Real QNX OS 8.0 `/tmp/ham.log` Excerpt (Captured from Live QEMU Run)

```text
36.922777344s: Ham: Entity aegis_sensor_rm missed heartbeat: severity low
37.923170654s: Ham: Entity aegis_sensor_rm missed heartbeat: severity high
37.924616132s: User: aegis_sensor_rm/on_hb_missed_high/log_hb_miss: CONDHBEATMISSEDHIGH detected; terminating frozen Resource Manager via SIGKILL
37.924878937s: Ham: Notify signal signum/code/value:9/0/0 to pid: 3588114
37.925130469s: Ham: Notify pulse code/value:11/30 to pid/chid: 3436565/1
37.926599373s: Ham: Entity "aegis_sensor_rm" with pid: 3588114 died
37.929834427s: Ham: Restarted: /system/bin/aegis_sensor_rm -p /dev/aegis/telemetry -e aegis_sensor_rm -i 1000 -l 1 -h 2 -m 50 -w 30 -f /system/bin/aegis_fallback_ctl -N 3436565 -C 1 -F
37.937716069s: Ham: Notify pulse code/value:10/30 to pid/chid: 3436565/1
...
28.008437238s: Ham: Entity "aegis_sensor_rm" with pid: 4349970 died
28.009263532s: User: aegis_sensor_rm/on_death/log_escalate: Restart budget exhausted; escalating to safe fallback
28.009470928s: Ham: Executing: /system/bin/aegis_fallback_ctl -p /dev/aegis/telemetry
28.012140627s: Ham: Waiting for /dev/aegis/telemetry for 5000 milliseconds
28.015789865s: Ham: Notify pulse code/value:12/2 to pid/chid: 3862549/1
```

Across all 10 consecutive HAM assassinations (`kill_ham_guardian`), supervision relayed continuously across Guardian promotions (`4423682 -> 4431892 -> 4476930 -> 4485140 -> 4493314 -> 4501524 -> 4509698 -> 4517908 -> 4526082 -> 4534292 -> 4542466`, spawning Guardian `4550676` and recovering RM `4554770`), while `aegis_ctrl_client` stayed alive with `orig_fd == cur_fd == 3` and constant `4` open FDs. All **11/11 live microkernel & hardening checks** passed in `proof_summary.json` (`unit_test_qnx_ha_passed`, `io_read_valid_json`, `fallback_io_read_valid_json`, `tcp_unauth_rejected`, `fault_inject_optin_enforced`, `agent_auth_enabled`, `proc_ham_tree_inspected`, `fd_leak_baseline_proven`, `pulse_delivery_verified`, `recovery_cb_gain_synced`, `sliding_window_verified`).

---

## Where QNX Shows (Reviewer Evidence Map)

| File | Native QNX OS 8.0 APIs & Artifacts |
|---|---|
| `target/src/aegis_sensor_rm.c` | `<ha/ham.h>` (`HAMHBEATMIN`, `ham_connect`, `ham_attach_self`, `ham_heartbeat`, `CONDDEATH`, `CONDHBEATMISSEDHIGH`, `ham_action_restart`, `ham_action_execute`, `ham_action_waitfor`, `ham_action_notify_signal`, `ham_action_notify_pulse`, `ham_action_fail_execute`, `ham_action_log`, `ham_entity_condition_state`) + `<sys/iofunc.h>` / `<sys/dispatch.h>` (`resmgr_attach`, `dispatch_block`, `MsgReply`) + `CLOCK_MONOTONIC` sliding window + `ConnectClientInfoExt()` + `procmgr_ability()` |
| `target/src/aegis_fallback_ctl.c` | Native QNX Resource Manager (`resmgr_attach`, `iofunc_devctl_default`, `procmgr_ability` lockdown) spawned via `ham_action_execute()` onto `/dev/aegis/telemetry` for deterministic zero-output safe hold |
| `target/include/qnx_ha_client.h` & `target/src/aegis_ctrl_client.c` | Thread-safe `qnx_ha_client.h` (`open` + `dup2` + `qnx_ha_set_recovery_cb()` + `devctl`/`read`/`write`/`MsgSend`) + native `ChannelCreate(0)` / `MsgReceivePulse()` receiving live HAM Pulses (`code=10/11/12`) + `target/tests/test_qnx_ha_client.c` |
| `target/src/ham_studio_agent.c` | `<sys/procfs.h>` (`DCMD_PROC_INFO` on `/proc/<pid>/as`), `<sys/neutrino.h>` (`ConnectServerInfo()` open-FD audit), live `/proc/ham` virtual filesystem tree introspection (`INSPECT_HAM`), and HAM vs. Guardian thread-count separation |
| `host/qnx_ham_studio/c_scanner.py` & `ham_inspector.py` | 8-rule static C/C++ QNX 8.0 HAM scanner (`qnx-ham scan`, `QNXC001`–`QNXC008`) and live `/proc/ham` reverse-discovery YAML exporter (`qnx-ham inspect`) |
| `host/qnx_ham_studio/auditor.py` & `codegen.py` | 12-rule YAML SPOF auditor (`HAM001`–`HAM012`) + multi-entity C11 project generator verified 0-warning with `qcc` on both `gcc_ntox86_64` and `gcc_ntoaarch64le` |
| `codelab/self-healing-resource-managers-qnx8/` | Step-by-step QNX Codelab following `qnx/codelabs` metadata & `claat` structure |

---

## Companion Codelab, Security & Agent Discovery

- **QNX Codelab:** [codelab/self-healing-resource-managers-qnx8/self-healing-resource-managers-qnx8.md](codelab/self-healing-resource-managers-qnx8/self-healing-resource-managers-qnx8.md) (prepared for `github.com/qnx/codelabs` PR).
- **AI Agent Discovery & GEO/AEO:**
  - **Agent Skill:** [skills/qnx-ham/SKILL.md](skills/qnx-ham/SKILL.md) exposes verified `qnx-ham` CLI commands (`audit`, `scan`, `inspect`, `generate`, `synthesize`, `check-evidence`, `serve`, `mcp`).
  - **Model Context Protocol (MCP):** Run `qnx-ham mcp` (stdio) or `POST /mcp` (Streamable HTTP JSON-RPC 2.0) for `audit_topology`, `scan_c_source`, `generate_scaffold`, `synthesize_topology`, and `get_proof_evidence`.
  - **A2A Agent Card:** `GET /.well-known/agent.json` (alias `/.well-known/agent-card.json`) + enriched `/openapi.json`.
  - **LLMs / Answer Engine Guide:** [llms.txt](llms.txt) (served at `/llms.txt`) plus JSON-LD (`SoftwareApplication` & `FAQPage`) and OpenGraph metadata in `web/index.html`.
- **Security Hardening Summary:** Target C11 binaries build with PIE, Full RELRO, stack-protector-strong, and `_FORTIFY_SOURCE=2`; Resource Managers drop unneeded QNX abilities via `procmgr_ability()`, validate pulse subscriber PIDs via `ConnectClientInfoExt()`, and require explicit `-F` + root for chaos `devctl()`s; `ham_studio_agent` enforces constant-time token auth (`-k` / `QNX_HAM_AGENT_TOKEN`); `qnx-ham check-evidence` cryptographically verifies every file in `SHA256SUMS.txt`.

## Frequently Asked Questions (FAQ)

- **Why does QNX-HAM Studio ship `qnx_ha_client.h` instead of linking `-lha`?**
  QNX SDP 8.0 includes `ham` and `libham` (`com.qnx.qnx800.target.os_services.ham`), while legacy QNX 7.1 `libha` is absent. `target/include/qnx_ha_client.h` provides an Apache-2.0, thread-safe, `open()` + `dup2()` FD-preserving recovery library with `ha_attach()`-style post-recovery callbacks (`qnx_ha_set_recovery_cb()`), verified on QNX 8.0 via `ConnectServerInfo()` (`4` constant FDs vs. `4 -> 14` leaked on naive `open()`).
- **Why does `HAM002` / `QNXC001` enforce `heartbeat.interval_ms >= 1000`?**
  QNX OS 8.0 `<ha/ham.h>` defines `#define HAMHBEATMIN 1000000000UL` (`1000 ms`); passing smaller periods to `ham_attach_self()` fails with `EINVAL`.
- **What happens if `/system/bin/ham` itself is killed with `SIGKILL`?**
  HAM mirrors its state to its built-in Guardian process (`DCMD_HAM_GUARDATTACH`). On `SIGKILL`, the Guardian immediately promotes to become the new HAM daemon, spawns a fresh Guardian mirror, and continues recovering Resource Managers and delivering microkernel Pulses without interruption.

## License

Apache License 2.0 - see [LICENSE](LICENSE).
