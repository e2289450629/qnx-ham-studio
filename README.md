<p align="center">
  <img src="docs/assets/logo-banner.svg" alt="QNX-HAM Studio — QNX OS 8.0 Microkernel High Availability Workbench" width="100%" />
</p>

# QNX-HAM Studio

**Declarative High-Availability, Microkernel Self-Healing, QNX 8.0 C/C++ & IFS Static Scanner, and Chaos Verification Workbench for QNX OS 8.0.**

QNX-HAM Studio brings QNX OS 8.0's native **High Availability Manager (`ham`, Guardian mirroring, `libham`, `/proc/ham`, microkernel Pulses, `CONDSTATE`, `CONDRAISE`, `CONDABNORMALDEATH`)** into a complete developer workflow: catch QNX 8.0 HA & migration bugs in CI before flashing, replace missing QNX 7.1 `libha` with a thread-safe Apache-2.0 `dup2()` header library, generate zero-warning multi-entity C11 scaffolds, and verify live microkernel self-healing in QEMU.

- **Try Online (Zero Install, 1-Second Replay):** [Live Interactive Avionics Workbench (GitHub Pages)](https://e2289450629.github.io/qnx-ham-studio/) - scrub 12 captured QNX 8.0 frames (including **2-RM ADAS fault isolation** and **Kill HAM Itself**), auto-fix 9 YAML SPOF errors (+ 2 warnings), and inspect C/IFS SARIF scans directly in your browser.
- **Zero-SDP Developer Tooling:** `qnx-ham scan` (12 C/C++ rules `QNXC001-QNXC012`), `qnx-ham check-image` (6 IFS rules `QNXIMG001-QNXIMG006`), `qnx-ham audit` (12 YAML rules `HAM001-HAM012`), reusable [GitHub Action (`action.yml`)](action.yml), and MCP/A2A agent endpoints.
- **Proven Application Continuity on Live QNX OS 8.0 QEMU:** **60/60** managed application recovery trials passed vs. **60/60** unguarded baseline failures/leaks (`0` client crashes, `0` orphan FDs) + **2-RM ADAS isolation** (radar heals while brake stays uninterrupted) + uninterrupted client recovery across **10 consecutive simulated supervisor kills** leveraging QNX's built-in HAM Guardian, cryptographically sealed in `SHA256SUMS.txt`.

> **QNX Non-Commercial License v7 Section 4.6(i) Compliance:** All verification counts in this repository evaluate **QNX-HAM Studio's own applications** (`aegis_sensor_rm`, `aegis_fallback_ctl`, `aegis_ctrl_client`, and generated ADAS RMs: PID recovery, client crash counts, post-recovery config syncs, and microkernel open-FD counts via `ConnectServerInfo()`), while leveraging QNX OS 8.0's built-in HAM & Guardian platform primitives. No QNX OS or middleware performance benchmarks or cross-OS speed comparisons are measured or published.

![QNX-HAM Studio Workbench showing Guardian Promotion, Native HAM Pulses, and 120-Trial Functional Proof](docs/assets/workbench-guardian-promotion.png)

<details>
<summary>More Workbench Screenshots (Clickable YAML SPOF Graph, 12-Rule C/C++ Scanner + SARIF, Safe Fallback Escalation, 120-Trial Proof Matrix + 15 Microkernel Checks)</summary>

![Clickable Dynamic YAML SPOF Graph and 12-Rule Auditor](docs/assets/workbench-spof-auditor.png)
![12-Rule QNX 8.0 C/C++ HAM Anti-Pattern Scanner, SARIF Export, and Multi-RM ADAS Graph](docs/assets/workbench-c-scanner.png)
![Sliding-Window Safe Fallback Escalation](docs/assets/workbench-safe-fallback.png)
![120-Trial Verified Proof Matrix, 15 Live Microkernel Checks, and SHA-256 Manifest](docs/assets/workbench-proof-matrix.png)

</details>

---

## Why QNX OS 8.0 Microkernel? (QNX-Specific Primitives Matrix)

QNX-HAM Studio is built around capabilities unique to QNX OS 8.0's microkernel architecture that cannot be cleanly replicated by monolithic-kernel service managers (such as Linux `systemd`):

| QNX OS 8.0 Native Primitive | How QNX-HAM Studio Uses It | Architectural Contrast with Monolithic Kernel Supervisors |
|---|---|---|
| **User-Space Resource Managers (`resmgr_attach` / `dispatch_block`)** | Faulting drivers (`SIGSEGV` / `SIGKILL` / deadlock) fail strictly inside an isolated user process; another RM (`brake_actuator_rm`) runs with `0` disruption. | Kernel-space drivers share kernel memory; a null dereference or deadlock risks a full kernel panic. |
| **Built-in HAM Guardian Mirror (`DCMD_HAM_GUARDATTACH`)** | Leveraging QNX's built-in Guardian promotion, our Resource Manager and `aegis_ctrl_client` maintain recovery continuity with `0` crashes and `0` FD leaks across 10 consecutive simulated supervisor kills. | Terminating a single user-space watchdog or PID 1 supervisor leaves services unmonitored or halts the host. |
| **`/proc/ham` Live Virtual Filesystem** | `ham_studio_agent` and `qnx-ham inspect` traverse `/proc/ham/<entity>/<condition>/<action>` natively on any QNX 8.0 node and reverse-export an editable draft YAML topology. | No kernel-integrated hierarchical HA condition/action virtual filesystem exists by default. |
| **Non-Blocking Microkernel Pulses (`ham_action_notify_pulse` + `ChannelCreate`)** | HAM delivers 5 distinct native pulses (`code=10/11/12/13/14`) directly to client channels, waking `pthread_cond_timedwait()` on arrival (`30` cumulative condvar wakeups across 30 fault trials verified). | Clients typically rely on polling loops, external brokers, or separate socket IPC daemons to observe driver transitions. |
| **Pathname Transparent Hand-Off + `qnx_ha_client.h` (`dup2`)** | Primary RM or `aegis_fallback_ctl` re-mounts `/dev/aegis/telemetry`; `qnx_ha_client.h` restores the exact original FD slot (`orig_fd == cur_fd == 3`, `0` leaks via `ConnectServerInfo()`). | Legacy QNX 7.1 `libha` is absent in SDP 8.0; naive POSIX `open()` retries leak FDs (`4 -> 14` proven in our baseline). |

---

## QNX 7.1 `libha` to QNX 8.0 `qnx_ha_client.h` Quick Migration

QNX SDP 8.0 ships `libham` without legacy QNX 7.1 `libha` (`<ha/ha.h>`). Drop [`target/include/qnx_ha_client.h`](target/include/qnx_ha_client.h) (Apache-2.0, single header, zero extra IFS `.so`) directly into any QNX 8.0 client ([full guide](docs/QNX_HA_CLIENT.md)):

| Legacy QNX 7.1 `libha` (`-lha`) | QNX OS 8.0 `qnx_ha_client.h` (Header-Only) | Key Guarantee |
|---|---|---|
| `ha_open(path, oflag, rfn, ...)` | `qnx_ha_open(&conn, path, oflag, 1, retries, backoff_ms)` | Bounded startup retry + absolute path validation |
| `ha_attach(fd, rfn, rhdl, flags)` | `qnx_ha_set_recovery_cb(&conn, cb, ctx)` | Runs under `pthread_mutex_t` right after `dup2()` to re-sync device config |
| `ha_reopen(fd, path, oflag, ...)` | `qnx_ha_reopen(&conn)` | Atomic `open()` + `dup2(fresh, orig_fd)` + `FD_CLOEXEC` preservation (`0` leaks) |
| `devctl` / `MsgSend` / `read` / `write` | `qnx_ha_devctl` / `qnx_ha_msgsend` / `qnx_ha_read` / `qnx_ha_write` | Strict `errno` classification (retries teardown errors, never masks `EINVAL`/`EACCES`) |

---

## Key Capabilities

- **12-Rule Static QNX 8.0 C/C++ Anti-Pattern Scanner (`qnx-ham scan --sarif --junit`)**: Zero-SDP preflight scanner (see [Design Tradeoffs](docs/ARCHITECTURE.md#9-design-tradeoffs--known-limitations)) that checks arbitrary QNX C/C++ driver and client source trees against 12 real QNX OS 8.0 rules (`QNXC001`–`QNXC012`): sub-`HAMHBEATMIN` (`< 1000 ms`) heartbeat intervals, `_IO_STAT` vs. `EEXIST` main-thread circular deadlocks on `ham_action_waitfor()`, inverted miss thresholds (`hpdl >= hpdh`), missing `CONDHBEATMISSEDHIGH` or `SIGKILL` action, missing `ham_action_fail_execute()`, unguarded `/dev/*` client loops, deprecated QNX 7.1 `<ha/ha.h>` / `ha_open()` calls, dangling local stack buffers passed to `_RESMGR_PTR()` (`QNXC009`), calling `ham_action_restart()` after `procmgr_ability(PROCMGR_AOP_DENY | PROCMGR_AID_SPAWN)` (`QNXC010`), hardcoded Linux `/proc/<pid>/fd` paths (`QNXC011`), and `ChannelCreate(_NTO_CHF_PRIVATE)` blocking HAM pulses (`QNXC012`).
- **6-Rule QNX 8.0 `mkqnximage` / IFS Image Checker (`qnx-ham check-image`)**: Statically verifies `system_files.custom` snippets and `.build` IFS buildfiles before flashing (`QNXIMG001`–`QNXIMG006`: `libham.so.2`, `[type=link] libham.so=libham.so.2`, `ham`, `hamctrl`, startup `waitfor /proc/ham`, and legacy `libha.so` rejection) with SARIF 2.1.0 & JUnit XML outputs.
- **Live `/proc/ham` Virtual Filesystem Introspection & Generic Chaos (`qnx-ham inspect` & `KILL_ENTITY`)**: Walks QNX's native `/proc/ham/<entity>/<condition>/<action>` tree and `.info` metadata (`Entity Pid`, `HeartBeat Period`, `HB Low/High Mark`, `Num Restarts`, `HeartBeat State`) on **any** running QNX 8.0 target, reverse-exports an editable draft `ha-topology.yaml` (`--export-yaml`, clearly labeling kernel-observed entities/conditions/actions vs. inferred defaults to verify before deployment), and dispatches authenticated generic `KILL_ENTITY <entity_name>` fault injection.
- **12-Rule QNX 8.0 Static SPOF Auditor & Interactive Clickable Topology Graph (`qnx-ham audit --sarif --junit`)**: Validates declarative multi-RM `ha-topology.yaml` specs (`HAM001`–`HAM012`), overlays inline SPOF badges directly onto the interactive SVG topology graph (clicking any node highlights & scrolls to the exact YAML line and audit finding), and emits CI exit codes (`0`/`1`), SARIF 2.1.0, JUnit XML, and an automated unified diff repair patch.
- **Multi-Entity & Black-Box External Supervisor C11 Generator (`qnx-ham generate` / `synthesize`)**: Emits complete, zero-warning `qcc` projects for:
  - **Self-attaching multi-RM topologies** (`topologies/adas-multi-rm-ha.yaml`): per-entity Resource Manager `.c` files (`CLOCK_MONOTONIC` sliding-window budget + `procmgr_ability()` + `MsgReply()`), per-entity Safe-Fallback RM `.c` files, bundled `qnx_ha_client.h`, recovery-aware clients, dual-arch `Makefile`, and launch script — **verified end-to-end live in QNX 8.0 QEMU** (`multi_rm_proof.json`).
  - **Closed-source / third-party black-box binaries (`self_attach: false`)** (`topologies/blackbox-external-ha.yaml`): generates external QNX 8.0 HAM supervisors using `ham_attach()` / `ham_entity()` + `CONDABNORMALDEATH` (`HENTITYKEEPONDEATH` + `HREARMAFTERRESTART`) without requiring target binary source modifications.
- **Standalone QNX 8.0 `libha` Replacement (`target/include/qnx_ha_client.h` + [Migration Guide](docs/QNX_HA_CLIENT.md))**: QNX SDP 8.0 ships `libham` without legacy QNX 7.1 `libha`. Our Apache-2.0 header-only library provides `pthread_mutex_t` thread safety, FD-preserving `open()` + `dup2()` recovery, `ha_attach()`-style post-recovery callbacks (`qnx_ha_set_recovery_cb()`), wrappers for `devctl()`, `read()`, `write()`, and native `MsgSend()`, verified by standalone C11 unit tests (`target/tests/test_qnx_ha_client.c`) on **both** QNX 8.0 target and Linux CI (`gcc -Wall -Wextra -Werror`).
- **Native QNX 8.0 Microkernel Target Suite (`target/`)**: Five zero-warning, hardened C11 binaries (`-D_FORTIFY_SOURCE=2 -fstack-protector-strong -fPIE -pie -Wl,-z,relro,-z,now`) compiled for both **`gcc_ntox86_64` (QEMU)** and **`gcc_ntoaarch64le` (Raspberry Pi 5)**:
  - `aegis_sensor_rm`: Primary Resource Manager (`/dev/aegis/telemetry`, mode `0660`) with `CLOCK_MONOTONIC` sliding-window restart budgeting (`-m` / `-w`), worker-thread `ham_attach_self()` + `ham_heartbeat()`, full `CONDDEATH` + `CONDHBEATMISSEDHIGH` + `ham_condition_state()` (`HEALTHY -> DEGRADED`) + `ham_condition_raise()` (sensor drift via `DCMD_AEGIS_RAISE_FAULT`), zero-trust `ConnectClientInfoExt()` validation, stateful `DCMD_AEGIS_SET_CONFIG`, `procmgr_ability()` spawn/fork denial, and opt-in `-F` chaos gating.
  - `aegis_fallback_ctl`: Deterministic zero-output `SAFE_FALLBACK` Resource Manager launched via `ham_action_execute()`, locked down via `procmgr_ability()` (`SPAWN` / `FORK` / `PATHSPACE` denied).
  - `aegis_ctrl_client`: Event-driven client combining `ChannelCreate(0)` + `MsgReceivePulse()` + `pthread_cond_timedwait(CLOCK_MONOTONIC)` (immediate pulse-driven wakeup on `AEGIS_PULSE_RM_DEATH` / `AEGIS_PULSE_ESCALATED`, plus handling `HB_MISSED`, `STATE_DEGRADED`, and `FAULT_RAISED` pulses) with `qnx_ha_client.h` (`dup2` FD preservation + recovery callback re-syncing `config_gain=250`), plus `-U` unguarded and `-L` naive FD-leak baseline modes.
  - `ham_studio_agent`: Universal QNX 8.0 microkernel auditor using `/proc/<pid>/as` (`DCMD_PROC_INFO`), `ConnectServerInfo()` open-FD inspection, live `/proc/ham` tree introspection (`INSPECT_HAM` with parsed live PIDs), generic `KILL_ENTITY <name>`, `INJECT_RAISE_FAULT`, and constant-time token-authenticated TCP `:5555` chaos bridge.
  - `test_qnx_ha_client`: Standalone C11 unit test binary verifying errno classification, `dup2` FD invariance, recovery callbacks, and concurrent thread-safe reopens.
- **Avionics Telemetry Console Workbench & Agent Discovery (`qnx-ham serve` / `qnx-ham mcp`)**: Dual-mode web console (**Live QNX 8.0 QEMU** + **Zero-SDP Offline Replay**) with Runtime + Clickable YAML Graph + Dynamic Live `/proc/ham` Multi-Entity SVG views, browser C/C++ scanner with **Download SARIF**, per-entity **Kill Entity** buttons, strict CSP/security headers, `/llms.txt`, `/.well-known/agent.json` (A2A), and JSON-RPC 2.0 **MCP** (`POST /mcp` & `qnx-ham mcp` stdio).

---

## Architecture

```mermaid
flowchart LR
    subgraph Host["Host Machine (Windows / Linux / macOS)"]
        SRC["Real QNX C/C++ Repo"] --> SCAN["qnx-ham scan\n(QNXC001-QNXC012 + SARIF)"]
        IFS["system_files.custom / .build"] --> IMG["qnx-ham check-image\n(QNXIMG001-QNXIMG006)"]
        YAML["ha-topology.yaml"] --> CLI["qnx-ham CLI\n(audit / generate / inspect / run-proof / serve)"]
        CLI --> GEN["Multi-RM & Black-Box C11 + qnx_ha_client.h\n(qcc -lham)"]
        CLI --> CI["CI Gate\n(SARIF 2.1.0 + JUnit XML + SHA-256)"]
        CLI <-->|"TCP :5555 or Recorded Replay"| UI["Avionics Telemetry Console\n(Dynamic Multi-Entity SVG + C Scan + /proc/ham)"]
    end

    subgraph Target["QNX OS 8.0.0 x86_64 (QEMU)"]
        PROCNTO["procnto-smp-instr\n(QNX Microkernel)"]
        HAM["/system/bin/ham\n(8 threads, /proc/ham)"]
        GUARD["ham Guardian Mirror\n(DCMD_HAM_GUARDATTACH)"]
        RM["aegis_sensor_rm / multi-RM\n(CONDDEATH + HB + CONDSTATE + CONDRAISE)"]
        FB["aegis_fallback_ctl\n(SAFE_FALLBACK zero-output)"]
        CLI_T["aegis_ctrl_client\n(ChannelCreate Pulse Wakeup +\nqnx_ha_client.h dup2 + CB)"]
        AGENT["ham_studio_agent\n(DCMD_PROC_INFO + ConnectServerInfo\n+ /proc/ham + KILL_ENTITY)"]

        HAM <-->|"Death Pulse"| GUARD
        HAM -->|"CONDDEATH / CONDHBEATMISSEDHIGH"| RM
        HAM -->|"ham_action_execute()"| FB
        HAM -->|"5x ham_action_notify_pulse()"| CLI_T
        CLI_T <-->|"devctl() IPC + SET_CONFIG"| RM
        CLI_T -.->|"Transparent failover"| FB
        AGENT -->|"Inspect PIDs, FDs & /proc/ham"| PROCNTO
    end

    CLI <-->|"QEMU hostfwd :5555 (Auth Token)"| AGENT
```

---

## Try It in 10 Seconds (No QNX License Required - Linux, macOS & Windows)

Judges and developers without QNX SDP 8.0 installed can either open the **[Online Static Workbench](https://e2289450629.github.io/qnx-ham-studio/)** in 1 click, or run the full host CLI, C/C++ scanner, IFS checker, YAML auditor, multi-entity C11 generator, and local Workbench immediately (uses cross-platform `./out/` paths):

```bash
git clone https://github.com/e2289450629/qnx-ham-studio.git
cd qnx-ham-studio
pip install -e "./host[dev]"
mkdir -p out

# 1. Static-scan real QNX C source code (12 rules QNXC001-QNXC012 + SARIF 2.1.0)
qnx-ham scan target/src --strict
qnx-ham scan examples/flawed_lidar_driver.c --sarif out/lidar.sarif --junit out/lidar.xml

# 2. Static-check QNX mkqnximage / IFS manifests (6 rules QNXIMG001-QNXIMG006)
qnx-ham check-image examples/valid_system_files.custom --strict
qnx-ham check-image examples/flawed_system_files.custom --sarif out/image.sarif

# 3. Catch 9 YAML SPOF errors (+ 2 warnings) and emit a repair diff (exits 1 -> repaired exits 0)
qnx-ham audit topologies/degraded-spof-bad.yaml --diff --write-repaired out/repaired.yaml --sarif out/audit.sarif
qnx-ham audit out/repaired.yaml --strict

# 4. Generate multi-RM ADAS & black-box external supervisor C11 projects
qnx-ham generate topologies/adas-multi-rm-ha.yaml --out out/adas-qnx8
qnx-ham generate topologies/blackbox-external-ha.yaml --out out/blackbox-qnx8
qnx-ham scan out/adas-qnx8 --strict
qnx-ham scan out/blackbox-qnx8 --strict

# 5. Verify SHA-256 evidence integrity, pytest suite, and launch the Avionics Workbench
qnx-ham check-evidence evidence/qnx800-x86_64-qemu
pytest host/tests -v
qnx-ham serve --mode replay --port 8080
# Browse to http://127.0.0.1:8080
```

> **Linux/macOS Host C11 Unit Test (GCC + ThreadSanitizer):**
> ```bash
> gcc -std=c11 -Wall -Wextra -Werror -O2 -pthread -Itarget/include target/tests/test_qnx_ha_client.c -o out/test_qnx_ha_client && ./out/test_qnx_ha_client
> gcc -std=c11 -Wall -Wextra -Werror -O1 -g -pthread -fsanitize=thread -Itarget/include target/tests/test_qnx_ha_client.c -o out/test_qnx_ha_client_tsan && ./out/test_qnx_ha_client_tsan
> ```

### Drop Into Any QNX Repo in 6 Lines (Reusable GitHub Action + SARIF Code Scanning)

Add [`action.yml`](action.yml) to any QNX 8.0 repository to gate PRs on HAM topologies, C/C++ drivers, and `mkqnximage` IFS files with zero QNX SDP license required on CI runners:

```yaml
- name: QNX 8.0 High-Availability Static Guard
  uses: e2289450629/qnx-ham-studio@main
  with:
    topology: topologies/telemetry-ha.yaml
    c-path: target/src
    image-file: examples/valid_system_files.custom
    strict: "true"
    sarif-dir: qnx-ham-reports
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

### 2. Cross-Compile All 5 QNX 8.0 Target Binaries (+ Optional Generated ADAS 2-RM Binaries)
```bash
# Source SDP 8.0 first (qnxsdp-env.sh on Linux/WSL or qnxsdp-env.bat on Windows)
make -C target                       # Builds target/build/gcc_ntox86_64/*
make -C target ARCH=gcc_ntoaarch64le # Optional ARM64 / Raspberry Pi 5 build
```

### 3. Build & Validate QEMU Image with `mkqnximage` + `qnx-ham check-image`
```bash
mkdir -p ~/qnx-vm/qnx800-ham-qemu && cd ~/qnx-vm/qnx800-ham-qemu
mkqnximage --type=qemu --arch=x86_64 --ssh-ident=none --hostname=qnx-ham-target
```
Add `libham.so.2`, `[type=link] libham.so=libham.so.2`, `ham`, `hamctrl`, and your compiled binaries (plus the optional 6 generated ADAS 2-RM binaries from `qnx-ham generate topologies/adas-multi-rm-ha.yaml --out out/adas-qnx8 && make -C out/adas-qnx8` to include the 2-RM isolation stage) to `local/snippets/system_files.custom` (see [`examples/valid_system_files.custom`](examples/valid_system_files.custom)), validate with `qnx-ham check-image local/snippets/system_files.custom --strict`, rebuild with `mkqnximage --build`, and run the self-contained verification suite (which boots QEMU, runs all trials, and shuts down QEMU cleanly):
```bash
# Return to the repository root first
cd /path/to/qnx-ham-studio
qnx-ham run-proof --trials 10 --vm-dir ~/qnx-vm/qnx800-ham-qemu --out evidence/qnx800-x86_64-qemu
```
To interactively inspect `/proc/ham` and drive the Workbench in Live mode while a QEMU guest is running (`ham_studio_agent -p 5555` active with `QNX_HAM_AGENT_TOKEN=qnx-demo-token`):
```bash
qnx-ham inspect --qemu-host 127.0.0.1 --qemu-port 5555 --agent-token qnx-demo-token --export-yaml out/discovered.yaml
qnx-ham serve --mode live --port 8080 --agent-token qnx-demo-token
```

---

## 120-Trial QNX OS 8.0 Proof Results (60 Contrast Baseline + 60 Managed + 2-RM Isolation)

*See [docs/PROOF_TESTS.md](docs/PROOF_TESTS.md), [evidence/qnx800-x86_64-qemu/PROOF_REPORT.md](evidence/qnx800-x86_64-qemu/PROOF_REPORT.md), and [evidence/qnx800-x86_64-qemu/multi_rm_proof.json](evidence/qnx800-x86_64-qemu/multi_rm_proof.json) for raw QEMU logs, `/tmp/ham.log`, live `/proc/ham` tree (`ham_tree.json`), JUnit XML, and `SHA256SUMS.txt`.*

### Verified Summary Matrix (`QNX qnx-ham-target 8.0.0 x86_64` in QEMU)

| Scenario | Trials | Contrast Baseline Result | QNX-HAM Managed Passed | Client Crashes | Orphan FDs / Processes | QNX 8.0 Mechanism Verified |
|---|---:|---:|---:|---:|---:|---|
| `sigkill_resmgr` | 10 | 10/10 failed (no HAM) | **10/10** | 0 | 0 | `CONDDEATH` -> `ham_action_restart()` + Pulse (`code=10`) wakeup + `qnx_ha_reopen(dup2 + CB gain=250)` |
| `sigsegv_resmgr` | 10 | 10/10 failed (no HAM) | **10/10** | 0 | 0 | `DCMD_AEGIS_TRIGGER_SEGV` -> `CONDDEATH` -> `ham_action_restart()` + Pulse wakeup + CB |
| `heartbeat_deadlock` | 10 | 10/10 wedged (no HAM) | **10/10** | 0 | 0 | `ham_heartbeat()` freeze -> `CONDHBEATMISSEDHIGH` (`code=11` + `SIGKILL`) -> `CONDDEATH` (`code=10`) -> restart |
| `crash_loop_escalation` | 10 | **10/10 looped (`-m 50`, `gen=21`, no fallback)** | **10/10** | 0 | 0 | `CLOCK_MONOTONIC` sliding window + `ham_action_execute(aegis_fallback_ctl)` + Pulse (`code=12`) -> `SAFE_FALLBACK` |
| `kill_ham_guardian` | 10 | **10/10 permanent loss (no Guardian)** | **10/10** | 0 | 0 | `SIGKILL` on `/system/bin/ham` -> Guardian promotes to HAM + spawns new Guardian + recovers RM |
| `procfs_hygiene_audit` | 10 | **10/10 leaked (`-L` `4 -> 14 FDs`)** | **10/10 (`4` FDs)** | 0 | 0 | `ConnectServerInfo()` proves `qnx_ha_client.h` (`dup2`) stays constant `4` FDs vs. naive `-L` leak `4 -> 14` |
| **Total** | **60** | **60/60 baseline failed/leaked** | **60/60 passed** | **0** | **0** | All 9 evidence artifacts cryptographically sealed in `SHA256SUMS.txt` |

### End-to-End Generated Multi-Entity ADAS 2-RM Proof (`evidence/qnx800-x86_64-qemu/multi_rm_proof.json`)

Generated directly by `qnx-ham generate topologies/adas-multi-rm-ha.yaml`, compiled zero-warning with `qcc`, and executed live on QNX OS 8.0 QEMU:
- Live `INSPECT_HAM` discovered **`entity_count == 2`** (`radar_sensor_rm` PID `4976658` & `brake_actuator_rm` PID `4976660`) and reverse-exported a valid 2-RM `ha-topology.yaml` passing all 12 audit rules (`0` errors, `0` warnings).
- Generic **`KILL_ENTITY radar_sensor_rm`** terminated only `radar_sensor_rm` (`4976658 -> 5029906`): `adas_fusion_planner` recovered transparently (`reopen_count=1`, `recovery_cb_count=1`, `orig_fd == cur_fd == 3`), while **`brake_actuator_rm` stayed untouched (`4976660 == 4976660`)** and `brake_safety_monitor` experienced **`reopen_count == 0`** (zero cross-service disruption).

### Real QNX OS 8.0 `/tmp/ham.log` Excerpt (Captured from Live QEMU Run)

```text
40.486219720s: User: aegis_sensor_rm/on_state_degraded/log_state_degraded: CONDSTATE HEALTHY->DEGRADED transition reported to HAM
Notify pulse code/value:13/31 to pid/chid: 3801109/1
40.487427255s: Ham: Entity Condition Raised: aegis_sensor_rm
40.488329054s: User: aegis_sensor_rm/on_fault_raised/log_fault_raised: CONDRAISE internal sensor drift fault reported to HAM
Notify pulse code/value:14/2 to pid/chid: 3801109/1
...
41.711081582s: Ham: Entity "aegis_sensor_rm" with pid: 3956754 died
41.712026732s: User: aegis_sensor_rm/on_death/log_restart: CONDDEATH detected; restarting primary Resource Manager
41.714880312s: Ham: Restarted: /system/bin/aegis_sensor_rm -p /dev/aegis/telemetry -e aegis_sensor_rm -i 1000 -l 1 -h 2 -m 50 -w 30 -f /system/bin/aegis_fallback_ctl -N 3801109 -C 1 -F
41.721992035s: Ham: Notify pulse code/value:10/31 to pid/chid: 3801109/1
...
25.525713541s: Ham: Entity "aegis_sensor_rm" with pid: 4653074 died
25.527112607s: User: aegis_sensor_rm/on_death/log_escalate: Restart budget exhausted; escalating to safe fallback
25.527294333s: Ham: Executing: /system/bin/aegis_fallback_ctl -p /dev/aegis/telemetry
25.533905169s: Ham: Notify pulse code/value:12/2 to pid/chid: 4247573/1
```

Across all 10 consecutive HAM assassinations (`kill_ham_guardian`), supervision relayed continuously across Guardian promotions (`4726786 -> 4734996 -> 4780034 -> 4788244 -> 4796418 -> 4804628 -> 4812802 -> 4821012 -> 4829186 -> 4837396 -> 4845570`, spawning Guardian `4853780` and recovering RM `4857874`), while `aegis_ctrl_client` stayed alive with `orig_fd == cur_fd == 3` and constant `4` open FDs. All **15/15 live microkernel & hardening checks** passed in `proof_summary.json` (`unit_test_qnx_ha_passed`, `io_read_valid_json`, `fallback_io_read_valid_json`, `tcp_unauth_rejected`, `fault_inject_optin_enforced`, `agent_auth_enabled`, `proc_ham_tree_inspected`, `fd_leak_baseline_proven`, `pulse_delivery_verified`, `pulse_wakeup_verified`, `recovery_cb_gain_synced`, `condstate_raise_verified`, `kill_entity_verified`, `sliding_window_verified`, `multi_rm_verified`).

---

## Where QNX Shows (Reviewer Evidence Map)

| File | Native QNX OS 8.0 APIs & Artifacts |
|---|---|
| `target/src/aegis_sensor_rm.c` | `<ha/ham.h>` (`HAMHBEATMIN`, `ham_connect`, `ham_attach_self`, `ham_heartbeat`, `CONDDEATH`, `CONDHBEATMISSEDHIGH`, `ham_condition_state`, `ham_condition_raise`, `ham_action_restart`, `ham_action_execute`, `ham_action_waitfor`, `ham_action_notify_signal`, `ham_action_notify_pulse`, `ham_action_fail_execute`, `ham_action_log`, `ham_entity_condition_state`, `ham_entity_condition_raise`) + `<sys/iofunc.h>` / `<sys/dispatch.h>` (`resmgr_attach`, `dispatch_block`, `MsgReply`) + `CLOCK_MONOTONIC` sliding window + `ConnectClientInfoExt()` + `procmgr_ability()` |
| `target/src/aegis_fallback_ctl.c` | Native QNX Resource Manager (`resmgr_attach`, `iofunc_devctl_default`, `procmgr_ability` lockdown) spawned via `ham_action_execute()` onto `/dev/aegis/telemetry` for deterministic zero-output safe hold |
| `target/include/qnx_ha_client.h` & `target/src/aegis_ctrl_client.c` | Thread-safe `qnx_ha_client.h` (`open` + `dup2` + `qnx_ha_set_recovery_cb()` + `devctl`/`read`/`write`/`MsgSend`) + native `ChannelCreate(0)` / `MsgReceivePulse()` + `pthread_cond_timedwait(CLOCK_MONOTONIC)` receiving all 5 live HAM Pulses (`code=10/11/12/13/14`) + `target/tests/test_qnx_ha_client.c` + [docs/QNX_HA_CLIENT.md](docs/QNX_HA_CLIENT.md) |
| `target/src/ham_studio_agent.c` | `<sys/procfs.h>` (`DCMD_PROC_INFO` on `/proc/<pid>/as`), `<sys/neutrino.h>` (`ConnectServerInfo()` open-FD audit), live `/proc/ham` virtual filesystem tree introspection (`INSPECT_HAM`), generic `KILL_ENTITY <name>`, and `INJECT_RAISE_FAULT` |
| `host/qnx_ham_studio/c_scanner.py` & `image_checker.py` | 12-rule static C/C++ QNX 8.0 HAM scanner (`qnx-ham scan`, `QNXC001`–`QNXC012`) and 6-rule `mkqnximage` / IFS checker (`qnx-ham check-image`, `QNXIMG001`–`QNXIMG006`) with SARIF 2.1.0 & JUnit XML outputs |
| `host/qnx_ham_studio/auditor.py`, `ham_inspector.py` & `codegen.py` | 12-rule YAML SPOF auditor (`HAM001`–`HAM012`), live `/proc/ham` reverse-discovery YAML exporter (`qnx-ham inspect`), and multi-entity + black-box external supervisor (`ham_attach()` / `ham_entity()` + `CONDABNORMALDEATH`) C11 code generator verified 0-warning with `qcc` on both `gcc_ntox86_64` and `gcc_ntoaarch64le` |
| `codelab/self-healing-resource-managers-qnx8/` | Step-by-step QNX Codelab following `qnx/codelabs` metadata & `claat` structure |

---

## Companion Codelab, Migration Guide, Security & Agent Discovery

- **QNX Codelab:** [codelab/self-healing-resource-managers-qnx8/self-healing-resource-managers-qnx8.md](codelab/self-healing-resource-managers-qnx8/self-healing-resource-managers-qnx8.md) (prepared for `github.com/qnx/codelabs` PR).
- **QNX 7.1 `libha` -> QNX 8.0 Migration Guide:** [docs/QNX_HA_CLIENT.md](docs/QNX_HA_CLIENT.md).
- **AI Agent Discovery & GEO/AEO:**
  - **Agent Skill:** [skills/qnx-ham/SKILL.md](skills/qnx-ham/SKILL.md) exposes verified `qnx-ham` CLI commands (`audit`, `scan`, `check-image`, `inspect`, `generate`, `synthesize`, `check-evidence`, `run-proof`, `serve`, `mcp`, `export-demo`).
  - **Model Context Protocol (MCP):** Run `qnx-ham mcp` (stdio) or `POST /mcp` (Streamable HTTP JSON-RPC 2.0) for `audit_topology`, `scan_c_source`, `check_qnx_image`, `generate_scaffold`, `synthesize_topology`, and `get_proof_evidence`.
  - **A2A Agent Card:** `GET /.well-known/agent.json` (alias `/.well-known/agent-card.json`) + enriched `/openapi.json`.
  - **LLMs / Answer Engine Guide:** [llms.txt](llms.txt) (served at `/llms.txt`) plus JSON-LD (`SoftwareApplication` & `FAQPage`) and OpenGraph metadata (`/og-preview.png`) in `web/index.html`.
- **Security Policy & Threat Model:** See [SECURITY.md](SECURITY.md) for Target (`PIE`, Full RELRO, `procmgr_ability()`, opt-in `-F` chaos gating, constant-time auth) and Host (loopback default, strict no-`'unsafe-inline'` CSP, ReDoS/YAML-bomb/SSRF defenses, SHA-256 verification) hardening guarantees.

## Frequently Asked Questions (FAQ)

- **Why does QNX-HAM Studio ship `qnx_ha_client.h` instead of linking `-lha`?**
  QNX SDP 8.0 includes `ham` and `libham` (`com.qnx.qnx800.target.os_services.ham`), while legacy QNX 7.1 `libha` is absent. `target/include/qnx_ha_client.h` provides an Apache-2.0, thread-safe, `open()` + `dup2()` FD-preserving recovery library with `ha_attach()`-style post-recovery callbacks (`qnx_ha_set_recovery_cb()`), verified on QNX 8.0 via `ConnectServerInfo()` (`4` constant FDs vs. `4 -> 14` leaked on naive `open()`) and in CI via host GCC unit tests. See [docs/QNX_HA_CLIENT.md](docs/QNX_HA_CLIENT.md).
- **Why does `HAM002` / `QNXC001` enforce `heartbeat.interval_ms >= 1000`?**
  QNX OS 8.0 `<ha/ham.h>` defines `#define HAMHBEATMIN 1000000000UL` (`1000 ms`); passing smaller periods to `ham_attach_self()` fails with `EINVAL`.
- **What happens if `/system/bin/ham` itself is killed with `SIGKILL`?**
  HAM mirrors its state to its built-in Guardian process (`DCMD_HAM_GUARDATTACH`). On `SIGKILL`, the Guardian immediately promotes to become the new HAM daemon, spawns a fresh Guardian mirror, and continues recovering Resource Managers and delivering microkernel Pulses without interruption.

## License & Affiliation Disclaimer

Apache License 2.0 - see [LICENSE](LICENSE).

*QNX-HAM Studio is an independent open-source community project built for QNX OS 8.0; it is not officially affiliated with or endorsed by BlackBerry Limited or QNX Software Systems. QNX is a trademark of BlackBerry Limited.*
