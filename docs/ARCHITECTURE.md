# QNX-HAM Studio Architecture

## Why QNX OS 8.0 Microkernel Architecture Matters

On a monolithic operating system such as Linux, a crashing device driver runs inside kernel space and can trigger a kernel panic, taking down every control loop on the node. Even user-space supervisors require external watchdogs that themselves become a single point of failure when terminated.

QNX OS 8.0 isolates drivers, protocol stacks, and services in independent user-space **Resource Manager** processes communicating through synchronous microkernel message passing (`MsgSend`, `MsgReceive`, `MsgReply`, `devctl`) and pathname space mounting (`resmgr_attach`). On top of that foundation, QNX SDP 8.0 ships the native **High Availability Manager (`ham` + `libham` + `/proc/ham`)** through the QNX Software Center package `com.qnx.qnx800.target.os_services.ham`.

## Microkernel Self-Healing Mechanics Verified on QNX OS 8.0

### 1. HAM + Guardian Self-Resurrection Mirror
When `/system/bin/ham` launches, it automatically spawns a mirrored **Guardian** process (`DCMD_HAM_GUARDATTACH`) that monitors HAM's primary daemon via a kernel death pulse (`_GUARDIANPROCHAMDEATHPULSECODE`). When `SIGKILL` terminates HAM itself:
1. The Guardian immediately promotes itself to become the new primary HAM daemon (preserving `/proc/ham` and all registered entities).
2. The promoted HAM spawns a brand-new Guardian mirror.
3. Subsequent Resource Manager crashes are still recovered automatically without losing supervision or pulse notifications.

### 2. Avoiding the `_IO_STAT` / `EEXIST` Circular Wait on `ham_action_waitfor()`
During live QNX 8.0 testing, we verified an important systems subtlety:
- When HAM executes `ham_action_restart()` followed by `ham_action_waitfor("/dev/aegis/telemetry", 5000)`, HAM probes `/dev/aegis/telemetry` (`_IO_STAT`) before deleting the dead entity entry.
- If the newly spawned Resource Manager blocks its main thread calling `ham_attach_self()` before entering `dispatch_block()`, HAM's `waitfor` probe waits for `dispatch_block()` while `ham_attach_self()` returns `EEXIST`.
- **Solution implemented in `target/src/aegis_sensor_rm.c`, `host/qnx_ham_studio/codegen.py`, and detected statically by `qnx-ham scan` (`QNXC002`):** the Resource Manager calls `resmgr_attach()` and enters `dispatch_block()` immediately on the main thread, while a dedicated worker thread performs `ham_attach_self()` (with bounded `EEXIST` retry) and runs the `ham_heartbeat()` loop.

### 3. Native Microkernel Pulses (`ChannelCreate` + `MsgReceivePulse` + `ham_action_notify_pulse`)
Instead of relying solely on blind polling, `aegis_ctrl_client` creates a QNX microkernel channel (`ChannelCreate(0)`) with a dedicated `MsgReceivePulse()` listener thread and subscribes via `DCMD_AEGIS_SUBSCRIBE_PULSE`. `aegis_sensor_rm` verifies caller identity via `ConnectClientInfoExt()` (requiring `cinfo->pid == sub->pid` or root), attaches `ham_action_notify_pulse()` onto existing `on_death` and `on_hb_missed_high` condition handles (preserving least-privilege `procmgr_ability()` spawn denial), and delivers real microkernel pulses (`AEGIS_PULSE_RM_DEATH`, `AEGIS_PULSE_HB_MISSED`, `AEGIS_PULSE_ESCALATED`) directly from HAM to the client channel on every fault event.

### 4. Deadlock Recovery via `CONDHBEATMISSEDHIGH` + `ham_action_notify_signal(SIGKILL)`
In QNX OS 8.0 `<ha/ham.h>`, `HAMHBEATMIN` enforces a minimum heartbeat period of `1000000000UL` ns (`1000 ms`). When a Resource Manager deadlocks (simulated via `DCMD_AEGIS_FREEZE_HB`), the process remains alive in `/proc`, so `CONDDEATH` never fires on its own. QNX-HAM Studio registers `ham_action_notify_signal(c_hb, "kill_frozen_rm", 0, getpid(), SIGKILL, 0, 0, 0)` on `CONDHBEATMISSEDHIGH`: once missed heartbeats cross `hpdh`, HAM terminates the frozen process (delivering `AEGIS_PULSE_HB_MISSED`), immediately firing `CONDDEATH` (delivering `AEGIS_PULSE_RM_DEATH`) and running the deterministic restart or fallback escalation chain.

### 5. `CLOCK_MONOTONIC` Sliding-Window Escalation to `SAFE_FALLBACK`
To prevent both infinite crash-loops on persistent faults and false lockouts in long-running vehicles/medical devices, `aegis_sensor_rm` and generated C11 scaffolds track recent restart timestamps against `CLOCK_MONOTONIC` within `window_sec` (`-w`, default `30s`) using atomic temp-file + `rename()` updates. Crashes older than `window_sec` expire automatically; repeated crashes within the window exceeding `max_restarts` transition HAM entity state (`ham_entity_condition_state()`) and arm `ham_action_execute("/system/bin/aegis_fallback_ctl ...")`, mounting deterministic zero-output `SAFE_FALLBACK` frames onto the exact `/dev/aegis/telemetry` path.

### 6. Production-Grade QNX 8.0 `libha` Replacement (`target/include/qnx_ha_client.h`)
Because QNX SDP 8.0 ships `libham` without legacy QNX 7.1 `libha` (`ha_open` / `ha_attach` / `ha_reopen`), QNX-HAM Studio ships an Apache-2.0 header-only library (`target/include/qnx_ha_client.h`, verified by `target/tests/test_qnx_ha_client.c`) providing:
- `pthread_mutex_t` thread-safe connection recovery across concurrent threads;
- FD-preserving `open()` + `dup2()` onto the original descriptor slot (`orig_fd == cur_fd`, constant open FDs verified via `ConnectServerInfo()` vs. linear FD leaks on naive `open()`);
- `ha_attach()`-style post-recovery callback hook (`qnx_ha_set_recovery_cb()`), invoked under lock after `dup2()` to re-apply device configuration (`DCMD_AEGIS_SET_CONFIG`, restoring `config_gain=250`) and re-subscribe microkernel pulses before retrying the failed call;
- Full recovery-aware wrappers for `devctl()`, `read()`, `write()`, and native QNX `MsgSend()`.

### 7. Universal QNX 8.0 Developer Tooling (Zero Hardcoding to Demo Binaries)
- **Live `/proc/ham` Introspection (`qnx-ham inspect` & `INSPECT_HAM`):** `ham_studio_agent` walks QNX's native `/proc/ham/<entity>/<condition>/<action>` virtual filesystem and `.info` metadata files on ANY QNX 8.0 target, allowing `qnx-ham inspect --export-yaml` to reverse-engineer live supervision policies into auditable `ha-topology.yaml` specs.
- **Static QNX 8.0 C/C++ Anti-Pattern Scanner (`qnx-ham scan`):** Scans arbitrary QNX C/C++ source trees offline (zero SDP required) against 8 rules (`QNXC001`–`QNXC008`), catching sub-`HAMHBEATMIN` periods, `_IO_STAT`/`EEXIST` main-thread deadlocks, missing `SIGKILL` on `CONDHBEATMISSEDHIGH`, legacy QNX 7.1 `<ha/ha.h>` usage, and unguarded `/dev/*` client loops.
- **Multi-Entity C11 Code Generator (`qnx-ham generate`) & Dynamic YAML Graph:** Emits complete, zero-warning `qcc` projects for multi-Resource-Manager topologies (per-entity RM `.c`, per-entity Safe-Fallback `.c`, bundled `qnx_ha_client.h`, HA clients, dual-arch `Makefile`, launch script), paired with an interactive SVG topology graph displaying live inline SPOF error overlays.

### 8. Defense-in-Depth Security Hardening (Target + Host)
- **Compiler & Binary Hardening (`target/Makefile`):** All five QNX 8.0 binaries compile cleanly with `-D_FORTIFY_SOURCE=2 -fstack-protector-strong -fPIE -Wformat -Wformat-security -pie -Wl,-z,relro,-z,now` on both `gcc_ntox86_64` and `gcc_ntoaarch64le`.
- **QNX Microkernel Least-Privilege (`procmgr_ability` + `ConnectClientInfoExt`):** After attaching to the pathspace, `aegis_fallback_ctl` drops `PROCMGR_AID_SPAWN`, `PROCMGR_AID_FORK`, and `PROCMGR_AID_PATHSPACE`; `aegis_sensor_rm` drops `PROCMGR_AID_SPAWN` and `PROCMGR_AID_FORK`, tightens `/dev/aegis/telemetry` permissions (`0660`), validates pulse subscriber PID ownership via `ConnectClientInfoExt()`, and gates chaos `devctl()` commands behind explicit `-F` opt-in + root caller verification.
- **Authenticated Chaos Agent (`ham_studio_agent`):** Rejects unauthenticated TCP fault-injection commands by default, supports constant-time `-k` / `QNX_HAM_AGENT_TOKEN` authentication (`AUTH <token> <CMD>`), enforces 3-second `SO_RCVTIMEO`/`SO_SNDTIMEO` socket timeouts, and ignores `SIGPIPE`.
- **Host & Web Hardening:** Strict YAML identifier/path validation (blocking path traversal, shell/C injection, and YAML alias bombs via `yaml.scan`), SSRF + redirect blocking on `QNX_HAM_LLM_BASE_URL`, HTTP security headers (`CSP`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`), streaming-bounded 256 KiB payload limits, optional `X-API-Key`/Bearer enforcement on `/api/live/inject`, `/api/synthesize`, and `/mcp` (mandatory when binding non-loopback), and SHA-256 verification inside `qnx-ham check-evidence`.
