id: self-healing-resource-managers-qnx8
title: Self-Healing Resource Managers on QNX 8.0 with HAM, Guardian Mirroring, and FD-Preserving Recovery
summary: Install the QNX 8.0 High Availability Manager (HAM), build a self-healing Resource Manager in C11, survive SIGKILL, SIGSEGV, heartbeat deadlocks, crash-loop escalation, and killing HAM itself in QEMU.
categories: Systems & Microkernel, High Availability
tags: intermediate
platforms: QEMU, Windows, Ubuntu
published: 2026-12-07
featured: false
status: published
authors: Xuliu Tang
feedback_link: https://github.com/e2289450629/qnx-ham-studio/issues

# Self-Healing Resource Managers on QNX 8.0 with HAM, Guardian Mirroring, and FD-Preserving Recovery

## Overview
Duration: 2:00

In safety-critical automotive, medical, and robotics systems, crashing drivers must never crash the operating system or leave control loops wedged on stale file descriptors. Because QNX OS 8.0 isolates drivers as user-space **Resource Managers** communicating over synchronous microkernel message passing, a failed driver can be terminated, restarted, or escalated to a safe-hold fallback without rebooting the kernel.

In this codelab, you will build and verify a complete self-healing microkernel architecture on **QNX OS 8.0 in QEMU** using QNX's native **High Availability Manager (`ham` and `libham`)**:

* Install the QNX SDP 8.0 HAM package (`com.qnx.qnx800.target.os_services.ham`) and pack `/system/bin/ham` into a QEMU image with `mkqnximage`.
* Write a C11 Resource Manager (`/dev/aegis/telemetry`) that self-attaches to HAM (`ham_attach_self`) and emits liveness heartbeats (`ham_heartbeat`) compliant with QNX 8.0's `HAMHBEATMIN` (1000 ms) rule.
* Avoid a subtle real-world pitfall: the `_IO_STAT` vs. `EEXIST` circular wait when combining `ham_action_waitfor()` with `ham_attach_self()`.
* Recover a deadlocked Resource Manager via `CONDHBEATMISSEDHIGH` and `ham_action_notify_signal(SIGKILL)`.
* Escalate bounded crash loops into a deterministic zero-output fallback Resource Manager (`ham_action_execute`).
* Keep a control client alive with zero crashes and zero file-descriptor leaks using an FD-preserving `dup2()` recovery wrapper verified through `DCMD_PROC_INFO` and `ConnectServerInfo()`.
* **Kill `/system/bin/ham` itself with `SIGKILL`** and watch QNX HAM's built-in **Guardian** promote itself into the new HAM daemon while keeping all supervision intact.
* Enforce these architecture invariants in CI using [QNX-HAM Studio](https://github.com/e2289450629/qnx-ham-studio) (Apache-2.0).

### What you'll need

* A free non-commercial [QNX Everywhere](https://www.qnx.com/products/everywhere/) license and **QNX SDP 8.0** installed locally.
* **QEMU** (`qemu-system-x86_64`) on Windows or Linux (no physical board required).
* Python 3.10+ and `git` for the host CLI, static SPOF auditor, and Workbench.

---

## Install the QNX 8.0 HAM Package
Duration: 3:00

A fresh QNX SDP 8.0 baseline installation includes the compiler toolchain (`qcc`) and `mkqnximage`, while the High Availability Manager lives in a dedicated free QNX Software Center package: **`com.qnx.qnx800.target.os_services.ham`**.

Install it via QNX Software Center GUI or the headless CLI:

```bash
qnxsoftwarecenter_clt \
  -myqnx.user "YOUR_MYQNX_EMAIL" \
  -myqnx.password "YOUR_MYQNX_PASSWORD" \
  -destination "$QNX_BASE" \
  -installPackage com.qnx.qnx800.target.os_services.ham
```

Verify that the headers, target libraries, and daemons are present for both `x86_64` and `aarch64le`:

```bash
ls "$QNX_TARGET/usr/include/ha/ham.h"
ls "$QNX_TARGET/x86_64/usr/sbin/ham" "$QNX_TARGET/x86_64/usr/lib/libham.so.2"
```

Open `$QNX_TARGET/usr/include/ha/ham.h` and notice a critical QNX 8.0 constant:

```c
#define HAMHBEATMIN 1000000000UL /* minimum hb interval (1000 msec) */
```

Passing a heartbeat period smaller than `1000 ms` (`HAMHBEATMIN`) to `ham_attach_self()` fails with `EINVAL`. Always clamp or validate heartbeat periods to `>= 1000 ms`.

---

## Clone QNX-HAM Studio and Cross-Compile the Target Suite
Duration: 4:00

Clone the Apache-2.0 repository and install the host CLI:

```bash
git clone https://github.com/e2289450629/qnx-ham-studio.git
cd qnx-ham-studio
pip install -e "./host[dev]"
```

Source your QNX SDP 8.0 environment (`source ~/qnx800/qnxsdp-env.sh` on Linux/WSL, or `call C:\Users\<you>\qnx800\qnxsdp-env.bat` on Windows) and compile all four QNX 8.0 target binaries with `qcc`:

```bash
make -C target
```

This builds four zero-warning C11 binaries for `gcc_ntox86_64` (pass `ARCH=gcc_ntoaarch64le` for Raspberry Pi 5):

| Binary | QNX 8.0 APIs Used | Role |
|---|---|---|
| `aegis_sensor_rm` | `resmgr_attach`, `dispatch_block`, `ham_attach_self`, `ham_condition`, `ham_action_restart`, `ham_action_execute`, `ham_action_notify_signal`, `ham_heartbeat` | Primary telemetry Resource Manager at `/dev/aegis/telemetry` |
| `aegis_fallback_ctl` | `resmgr_attach`, `iofunc_devctl_default` | Zero-output safe-hold Resource Manager launched on escalation |
| `aegis_ctrl_client` | `devctl`, `open`, `dup2` (`qnx_ha_client.h`) | Recovery-aware client preserving exact FD slot across restarts |
| `ham_studio_agent` | `/proc/<pid>/as` (`DCMD_PROC_INFO`), `ConnectServerInfo()`, `devctl` | On-target microkernel auditor and TCP `:5555` chaos bridge |

---

## Build and Boot a HAM-Enabled QNX 8.0 QEMU Image
Duration: 5:00

Create a clean working directory outside your repository and initialize a QEMU `x86_64` image with `mkqnximage`:

```bash
mkdir -p ~/qnx-vm/qnx800-ham-qemu
cd ~/qnx-vm/qnx800-ham-qemu
mkqnximage --type=qemu --arch=x86_64 --ssh-ident=none --hostname=qnx-ham-target
```

Append the HAM runtime and your compiled binaries to `local/snippets/system_files.custom`:

```text
lib/libham.so.2=usr/lib/libham.so.2
[type=link] lib/libham.so=libham.so.2
bin/ham=usr/sbin/ham
bin/hamctrl=usr/sbin/hamctrl
bin/aegis_sensor_rm=/path/to/qnx-ham-studio/target/build/gcc_ntox86_64/aegis_sensor_rm
bin/aegis_fallback_ctl=/path/to/qnx-ham-studio/target/build/gcc_ntox86_64/aegis_fallback_ctl
bin/aegis_ctrl_client=/path/to/qnx-ham-studio/target/build/gcc_ntox86_64/aegis_ctrl_client
bin/ham_studio_agent=/path/to/qnx-ham-studio/target/build/gcc_ntox86_64/ham_studio_agent
```

Rebuild the disk image:

```bash
mkqnximage --build
```

Boot QNX OS 8.0 in QEMU (note `-cpu max` for x86_64 TCG support and user-mode port forwarding for `:5555`):

```bash
qemu-system-x86_64 \
  -m 2G -smp 2 -cpu max \
  -kernel output/ifs.bin \
  -drive file=output/disk-qemu,format=raw,if=ide \
  -netdev user,id=net0,hostfwd=tcp:127.0.0.1:5555-:5555 \
  -device virtio-net-pci,netdev=net0 \
  -nographic -serial mon:stdio
```

Wait for `Startup complete` and verify QNX 8.0 is running:

```sh
uname -a
# QNX qnx-ham-target 8.0.0 ... x86pc x86_64
```

---

## Understanding the Two Critical QNX 8.0 HAM Patterns
Duration: 4:00

Before triggering faults, inspect two real-world QNX 8.0 HAM behaviors encoded in `target/src/aegis_sensor_rm.c`.

### Pattern 1: Avoid the `_IO_STAT` vs. `EEXIST` Circular Wait
When `CONDDEATH` executes `ham_action_restart()` followed by `ham_action_waitfor("/dev/aegis/telemetry", 5000)`, HAM probes `/dev/aegis/telemetry` (`_IO_STAT`) **before** deleting the previous entity record. If the newly restarted Resource Manager calls `ham_attach_self()` synchronously on the main thread before entering `dispatch_block()`:

1. HAM's `waitfor` blocks waiting for `_IO_STAT` from `dispatch_block()`.
2. `ham_attach_self()` returns `EEXIST` because HAM has not finished tearing down the previous entity.

**Fix:** Call `resmgr_attach()` and enter `dispatch_block()` immediately on the main thread, and run `ham_attach_self()` (with a bounded `EEXIST` retry loop) plus `ham_heartbeat()` from a worker thread.

### Pattern 2: Recovering a Deadlocked Process with `CONDHBEATMISSEDHIGH`
A deadlocked Resource Manager is still alive in `/proc`, so `ham_action_restart()` alone will not replace it. Attach `ham_action_notify_signal()` to `CONDHBEATMISSEDHIGH` so HAM terminates the frozen PID with `SIGKILL`, immediately firing `CONDDEATH` and running the standard restart or fallback escalation chain:

```c
ham_condition_t *c_hb = ham_condition(ehdl, CONDHBEATMISSEDHIGH, "on_hb_missed_high", 0);
ham_action_notify_signal(c_hb, "kill_frozen_rm", 0, getpid(), SIGKILL, 0, 0, 0);
```

---

## Live Microkernel Chaos Lab in QNX 8.0 QEMU
Duration: 6:00

Inside your QNX 8.0 QEMU serial shell, launch HAM (with automatic Guardian mirroring), the primary Resource Manager, the recovery-aware client, and the microkernel auditor agent:

```sh
/system/bin/ham -vv -f /tmp/ham.log >/dev/null 2>&1 &
sleep 1
/system/bin/aegis_sensor_rm -F -p /dev/aegis/telemetry -i 1000 -l 1 -h 2 -m 2 -f /system/bin/aegis_fallback_ctl >/tmp/rm.log 2>&1 &
sleep 1
/system/bin/aegis_ctrl_client -p /dev/aegis/telemetry -r 25 -b 250 -t 200 >/tmp/client.log 2>&1 &
QNX_HAM_AGENT_TOKEN=qnx-demo-token /system/bin/ham_studio_agent -p 5555 >/tmp/agent.log 2>&1 &
```

> aside positive
> **Tip:** Pass `-F` to `aegis_sensor_rm` to explicitly opt in to chaos fault-injection `devctl()` commands (disabled by default for security; verified via `ConnectClientInfoExt()`), set `QNX_HAM_AGENT_TOKEN` (or `-k <token>`) on `ham_studio_agent` to authenticate TCP chaos commands, and always pass `-f /tmp/ham.log` to `/system/bin/ham`. To shut HAM and its Guardian down cleanly later, run `/system/bin/hamctrl -stop`.

Inspect live microkernel state via `DCMD_PROC_INFO` and `ConnectServerInfo()`:

```sh
/system/bin/ham_studio_agent -c STATUS
```

You will see TWO `ham` processes: the primary daemon (`threads: 8`) and its Guardian mirror (`threads: 1`, `ppid` equal to HAM's PID), plus `aegis_sensor_rm`, and `aegis_ctrl_client` holding `orig_fd: 3, cur_fd: 3, fds: 4`.

### Exercise 1: Kill the Driver (`SIGKILL`) and Verify Zero-Crash Reconnect
```sh
/system/bin/ham_studio_agent -c INJECT_SIGKILL
sleep 2
/system/bin/ham_studio_agent -c STATUS
```
Notice:
* `aegis_sensor_rm` now has a **new PID** and `gen: 2`.
* `aegis_ctrl_client` has the **exact same PID**, `crashed: false`, `orig_fd: 3 == cur_fd: 3`, `fds: 4` (zero FD leak), and `reopen_count: 1`.

### Exercise 2: Freeze Heartbeats (Deadlock Detection)
```sh
/system/bin/ham_studio_agent -c INJECT_DEADLOCK
sleep 4
/system/bin/ham_studio_agent -c STATUS
```
Inspect `/tmp/ham.log`. You should see QNX HAM escalate from low severity to high severity, send `SIGKILL` (`9`) to the frozen PID, and restart `/dev/aegis/telemetry`:

```text
Ham: Entity aegis_sensor_rm missed heartbeat: severity low
Ham: Entity aegis_sensor_rm missed heartbeat: severity high
User: aegis_sensor_rm/on_hb_missed_high/log_hb_miss: CONDHBEATMISSEDHIGH detected; terminating frozen Resource Manager via SIGKILL
Ham: Notify signal signum/code/value:9/0/0 to pid: 1314834
Ham: Entity "aegis_sensor_rm" with pid: 1314834 died
Ham: Restarted: /system/bin/aegis_sensor_rm -p /dev/aegis/telemetry -i 1000 -l 1 -h 2 -m 2 -f /system/bin/aegis_fallback_ctl
Ham: Waiting for /dev/aegis/telemetry for 5000 milliseconds
```

### Exercise 3: Exhaust Restart Budget -> `SAFE_FALLBACK` Escalation
Inject one more crash (`INJECT_SIGSEGV` or `INJECT_SIGKILL`) once `gen > max_restarts (2)`. HAM calls `ham_action_execute()` to spawn `aegis_fallback_ctl` on the exact same `/dev/aegis/telemetry` path:

```text
User: aegis_sensor_rm/on_death/log_escalate: Restart budget exhausted; escalating to safe fallback
Ham: Executing: /system/bin/aegis_fallback_ctl -p /dev/aegis/telemetry
Ham: Waiting for /dev/aegis/telemetry for 5000 milliseconds
```

`aegis_ctrl_client` transparently reconnects over the exact same file descriptor slot (`dup2`) and switches cleanly to `mode: "SAFE_FALLBACK"` with `sensor_milli: 0`.

### Exercise 4: Kill HAM Itself (`SIGKILL`) -> Guardian Self-Resurrection
```sh
/system/bin/ham_studio_agent -c INJECT_KILL_HAM
sleep 2
/system/bin/ham_studio_agent -c STATUS
```
Observe the Guardian's original PID become the new 8-thread HAM daemon while spawning a brand-new Guardian mirror PID (for example: killed HAM `1884162` -> Guardian `1892372` promotes to HAM and forks Guardian `1933314`). Kill `aegis_sensor_rm` again right afterward to prove supervision survived HAM's own death.

---

## Enforce HA Policies in CI and Try Offline Replay
Duration: 4:00

Even on developer laptops or CI runners **without QNX SDP 8.0 installed**, you can audit declarative HAM topologies, generate QNX 8.0 C11 scaffolds, and inspect captured QNX 8.0 sessions.

### 1. Catch SPOF Bugs Before Building an Image
Run the 12-rule static auditor on an intentionally broken topology:

```bash
qnx-ham audit topologies/degraded-spof-bad.yaml --diff --write-repaired /tmp/fixed.yaml
```

The command exits with code `1`, flags `HAM001` (Guardian disabled), `HAM002` (`interval_ms < HAMHBEATMIN`), `HAM006` (missing client recovery), `HAM007` (unbounded restarts), and prints a minimal unified diff. Re-auditing `/tmp/fixed.yaml` exits with code `0`.

### 2. Generate QNX 8.0 C11 Boilerplate
```bash
qnx-ham generate topologies/medical-infusion-ha.yaml --out /tmp/medical-scaffold
```

### 3. Inspect the 60-Trial QNX 8.0 Proof Workbench
```bash
qnx-ham serve --mode replay --port 8080 --agent-token qnx-demo-token
```
Open `http://127.0.0.1:8080` to step through the recorded 60-trial QNX OS 8.0 QEMU verification evidence, inspect `/tmp/ham.log`, test the YAML SPOF auditor, or switch to **Live QEMU Target** mode when your QEMU VM is running (authenticated with `--agent-token qnx-demo-token`).

![QNX-HAM Studio Avionics Telemetry Console showing HAM Guardian promotion and 60/60 functional proof](workbench-guardian-promotion.png)

---

## Summary and Next Steps
Duration: 1:00

You have built, crashed, and verified a self-healing QNX OS 8.0 microkernel architecture end to end:

* Installed `com.qnx.qnx800.target.os_services.ham` and configured HAM + Guardian mirroring in QEMU.
* Used native QNX 8.0 `libham` conditions (`CONDDEATH`, `CONDHBEATMISSEDHIGH`), actions (`ham_action_restart`, `ham_action_execute`, `ham_action_notify_signal`, `ham_action_waitfor`), and microkernel inspection (`DCMD_PROC_INFO`, `ConnectServerInfo`).
* Kept clients alive with zero crashes and constant file descriptor counts via FD-preserving `dup2()` recovery (`qnx_ha_client.h`).
* Automated 12-rule SPOF checks and C11 scaffolding via `qnx-ham`.

### Further reading
* [QNX-HAM Studio Repository & 60-Trial Proof Evidence](https://github.com/e2289450629/qnx-ham-studio)
* [QNX OS 8.0 High Availability Framework Documentation](https://www.qnx.com/developers/docs/8.0/)
