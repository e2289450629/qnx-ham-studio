# QNX-HAM Studio Architecture

## Why QNX OS 8.0 Microkernel Architecture Matters

On a monolithic operating system such as Linux, a crashing device driver runs inside kernel space and can trigger a kernel panic, taking down every control loop on the node. Even user-space supervisors require external watchdogs that themselves become a single point of failure when terminated.

QNX OS 8.0 isolates drivers, protocol stacks, and services in independent user-space **Resource Manager** processes communicating through synchronous microkernel message passing (`MsgSend`, `MsgReceive`, `MsgReply`, `devctl`) and pathname space mounting (`resmgr_attach`). On top of that foundation, QNX SDP 8.0 ships the native **High Availability Manager (`ham` + `libham`)** through the QNX Software Center package `com.qnx.qnx800.target.os_services.ham`.

## Microkernel Self-Healing Mechanics Verified on QNX OS 8.0

### 1. HAM + Guardian Self-Resurrection Mirror
When `/system/bin/ham` launches, it automatically spawns a mirrored **Guardian** process (`DCMD_HAM_GUARDATTACH`) that monitors HAM's primary daemon via a kernel death pulse (`_GUARDIANPROCHAMDEATHPULSECODE`). When `SIGKILL` terminates HAM itself:
1. The Guardian immediately promotes itself to become the new primary HAM daemon (preserving `/proc/ham` and all registered entities).
2. The promoted HAM spawns a brand-new Guardian mirror.
3. Subsequent Resource Manager crashes are still recovered automatically without losing supervision.

### 2. Avoiding the `_IO_STAT` / `EEXIST` Circular Wait on `ham_action_waitfor()`
During live QNX 8.0 testing, we verified an important systems subtlety:
- When HAM executes `ham_action_restart()` followed by `ham_action_waitfor("/dev/aegis/telemetry", 5000)`, HAM probes `/dev/aegis/telemetry` (`_IO_STAT`) before deleting the dead entity entry.
- If the newly spawned Resource Manager blocks its main thread calling `ham_attach_self()` before entering `dispatch_block()`, HAM's `waitfor` probe waits for `dispatch_block()` while `ham_attach_self()` returns `EEXIST`.
- **Solution implemented in `target/src/aegis_sensor_rm.c` and `host/qnx_ham_studio/codegen.py`:** the Resource Manager calls `resmgr_attach()` and enters `dispatch_block()` immediately on the main thread, while a dedicated worker thread performs `ham_attach_self()` (with bounded `EEXIST` retry) and runs the `ham_heartbeat()` loop.

### 3. Deadlock Recovery via `CONDHBEATMISSEDHIGH` + `ham_action_notify_signal(SIGKILL)`
In QNX OS 8.0 `<ha/ham.h>`, `HAMHBEATMIN` enforces a minimum heartbeat period of `1000000000UL` ns (`1000 ms`). When a Resource Manager deadlocks (simulated via `DCMD_AEGIS_FREEZE_HB`), the process remains alive in `/proc`, so `CONDDEATH` never fires on its own. QNX-HAM Studio registers `ham_action_notify_signal(c_hb, "kill_frozen_rm", 0, getpid(), SIGKILL, 0, 0, 0)` on `CONDHBEATMISSEDHIGH`: once missed heartbeats cross `hpdh`, HAM terminates the frozen process, immediately firing `CONDDEATH` and running the deterministic restart or fallback escalation chain.

### 4. Bounded Restart Escalation to `SAFE_FALLBACK`
To prevent infinite crash-loops on persistent hardware/software faults, `aegis_sensor_rm` tracks its restart generation against `max_restarts`. Once the budget is exceeded, it transitions HAM entity state (`ham_entity_condition_state()`) and arms `ham_action_execute("/system/bin/aegis_fallback_ctl ...")`. On the next failure, HAM launches `aegis_fallback_ctl`, which attaches the exact same `/dev/aegis/telemetry` mount point and serves deterministic zero-output `SAFE_FALLBACK` frames.

### 5. FD-Preserving Client Recovery on QNX OS 8.0 (`qnx_ha_client.h`)
Because QNX SDP 8.0 ships `libham` without legacy QNX 7.1 `libha`, QNX-HAM Studio provides a clean, Apache-2.0 header-only library (`target/include/qnx_ha_client.h`) implementing `qnx_ha_open()`, `qnx_ha_devctl()`, and FD-preserving `qnx_ha_reopen()` using `open()` + `dup2()` onto the original file descriptor slot. Verified via QNX's native `ConnectServerInfo()` syscall, client FD counts stay strictly constant (`0` leaks) across arbitrarily many recoveries.
