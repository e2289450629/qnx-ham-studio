# QNX-HAM Studio Architecture

## Why QNX OS 8.0 Microkernel Architecture Matters

On a monolithic operating system such as Linux, a crashing device driver runs inside kernel space and can trigger a kernel panic, taking down every control loop on the node. Even user-space supervisors require external watchdogs that themselves become a single point of failure when terminated.

QNX OS 8.0 isolates drivers, protocol stacks, and services in independent user-space **Resource Manager** processes communicating through synchronous microkernel message passing (`MsgSend`, `MsgReceive`, `MsgReply`, `devctl`) and pathname space mounting (`resmgr_attach`). On top of that foundation, QNX SDP 8.0 ships the native **High Availability Manager (`ham` + `libham` + `/proc/ham`)** through the QNX Software Center package `com.qnx.qnx800.target.os_services.ham`.

## Microkernel Self-Healing Mechanics Verified on QNX OS 8.0

### 1. HAM + Guardian Self-Resurrection Mirror
When `/system/bin/ham` launches, it automatically spawns a mirrored **Guardian** process (`DCMD_HAM_GUARDATTACH`) that monitors HAM's primary daemon via a kernel death pulse (`_GUARDIANPROCHAMDEATHPULSECODE`). When `SIGKILL` terminates HAM itself:
1. The Guardian immediately promotes itself to become the new primary HAM daemon (preserving `/proc/ham` and all registered entities).
2. The promoted HAM spawns a brand-new Guardian mirror.
3. Subsequent Resource Manager crashes are still recovered automatically without losing supervision or pulse notifications — proven across 10 consecutive HAM assassinations (`4726786 -> ... -> 4845570`) vs. 10/10 permanent supervision loss on a non-Guardian supervisor baseline.

### 2. Avoiding the `_IO_STAT` / `EEXIST` Circular Wait on `ham_action_waitfor()`
During live QNX 8.0 testing, we verified an important systems subtlety:
- When HAM executes `ham_action_restart()` followed by `ham_action_waitfor("/dev/aegis/telemetry", 5000)`, HAM probes `/dev/aegis/telemetry` (`_IO_STAT`) before deleting the dead entity entry.
- If the newly spawned Resource Manager blocks its main thread calling `ham_attach_self()` before entering `dispatch_block()`, HAM's `waitfor` probe waits for `dispatch_block()` while `ham_attach_self()` returns `EEXIST`.
- **Solution implemented in `target/src/aegis_sensor_rm.c`, `host/qnx_ham_studio/codegen.py`, and detected statically by `qnx-ham scan` (`QNXC002`):** the Resource Manager calls `resmgr_attach()` and enters `dispatch_block()` immediately on the main thread, while a dedicated worker thread performs `ham_attach_self()` (with bounded `EEXIST` retry) and runs the `ham_heartbeat()` loop.

### 3. Event-Driven Native Microkernel Pulses + `CONDSTATE` / `CONDRAISE` Loop
Instead of relying on blind polling, `aegis_ctrl_client` creates a public QNX microkernel channel (`ChannelCreate(0)` — never `_NTO_CHF_PRIVATE`, statically enforced by `QNXC012`) with a dedicated `MsgReceivePulse()` thread coupled to a `CLOCK_MONOTONIC` condition variable (`pthread_cond_timedwait`).
- `aegis_sensor_rm` validates caller identity via `ConnectClientInfoExt()`, attaches `ham_action_notify_pulse()` onto all four HAM conditions (`on_death`, `on_hb_missed_high`, `on_state_degraded`, `on_fault_raised`) via `ham_condition_handle()` without disturbing `restart_primary` after dropping `PROCMGR_AID_SPAWN` (enforced by `QNXC010`).
- When HAM delivers `AEGIS_PULSE_RM_DEATH` (`code=10`) or `AEGIS_PULSE_ESCALATED` (`code=12`), the pulse thread signals the condvar to wake the client main loop on arrival for an event-driven `dup2` reconnect without waiting for the poll timer (`30` cumulative condvar wakeups across 30 fault trials verified).
- Internal anomalies trigger `ham_entity_condition_state(ehdl, AEGIS_HSTATE_DEGRADED, 0)` (`ham_condition_state`) and `ham_entity_condition_raise(ehdl, DRIFT, SENSOR, WARN, 0)` (`ham_condition_raise`) via protected `DCMD_AEGIS_RAISE_FAULT`, emitting HAM log entries and delivering custom pulses `AEGIS_PULSE_STATE_DEGRADED` (`code=13`) and `AEGIS_PULSE_FAULT_RAISED` (`code=14`).

### 4. Deadlock Recovery via `CONDHBEATMISSEDHIGH` + `ham_action_notify_signal(SIGKILL)`
In QNX OS 8.0 `<ha/ham.h>`, `HAMHBEATMIN` enforces a minimum heartbeat period of `1000000000UL` ns (`1000 ms`). When a Resource Manager deadlocks (`DCMD_AEGIS_FREEZE_HB`), the process stays alive in `/proc`, so `CONDDEATH` never fires on its own. QNX-HAM Studio registers `ham_action_notify_signal(c_hb, "kill_frozen_rm", 0, getpid(), SIGKILL, 0, 0, 0)` on `CONDHBEATMISSEDHIGH`: once missed heartbeats cross `hpdh`, HAM terminates the frozen PID (delivering `AEGIS_PULSE_HB_MISSED`, `code=11`), immediately firing `CONDDEATH` (`code=10`) and running the restart or fallback escalation chain.

### 5. `CLOCK_MONOTONIC` Sliding-Window Escalation & Black-Box External Supervision
- **Sliding-Window Escalation:** `aegis_sensor_rm` and generated C11 scaffolds track recent restart timestamps against `CLOCK_MONOTONIC` within `window_sec` (`-w`, default `30s`) using atomic temp-file + `rename()`. Old crashes expire cleanly; rapid crash storms exceeding `max_restarts` invoke `ham_action_execute("/system/bin/aegis_fallback_ctl ...")`, mounting deterministic zero-output `SAFE_FALLBACK` frames onto `/dev/aegis/telemetry` (contrasted against an unbounded `-m 50` baseline that crash-loops indefinitely through `gen=21`).
- **Black-Box External Supervision (`self_attach: false`):** For closed-source or third-party QNX binaries that cannot be modified to call `ham_attach_self()`, `codegen.py` generates an external supervisor (`<entity>_supervisor.c`) using `ham_attach()` / `ham_entity()` (`HENTITYKEEPONDEATH`) and distinguishing `CONDABNORMALDEATH` (abnormal crashes / dumper events) from `CONDDEATH` (`topologies/blackbox-external-ha.yaml`).

### 6. Production-Grade QNX 8.0 `libha` Replacement (`target/include/qnx_ha_client.h`)
Because QNX SDP 8.0 ships `libham` without legacy QNX 7.1 `libha` (`ha_open` / `ha_attach` / `ha_reopen`), QNX-HAM Studio ships an Apache-2.0 header-only library (`target/include/qnx_ha_client.h`, documented in [docs/QNX_HA_CLIENT.md](QNX_HA_CLIENT.md) and verified by `target/tests/test_qnx_ha_client.c` on both QNX 8.0 and Linux CI) providing:
- `pthread_mutex_t` thread-safe connection recovery across concurrent threads;
- FD-preserving `open()` + `dup2()` onto the original descriptor slot (`orig_fd == cur_fd`, constant `4` FDs verified via `ConnectServerInfo()` vs. `4 -> 14` linear FD leaks on naive `open()`);
- `ha_attach()`-style post-recovery callback hook (`qnx_ha_set_recovery_cb()`), invoked under lock after `dup2()` to re-apply device configuration (`DCMD_AEGIS_SET_CONFIG`, restoring `config_gain=250`) and pulse subscriptions before retrying;
- Full recovery-aware wrappers for `devctl()`, `read()`, `write()`, and native QNX `MsgSend()`.

### 7. Universal QNX 8.0 Developer Tooling & CI Gate Suite
- **Live `/proc/ham` Introspection & Generic `KILL_ENTITY` (`qnx-ham inspect` & `/api/live/kill-entity`):** `ham_studio_agent` walks `/proc/ham/<entity>/<condition>/<action>` and `.info` files on ANY QNX 8.0 target, parses live `Entity Pid` values, executes generic `KILL_ENTITY <name>` chaos injection, and powers the dynamic Live Multi-Entity SVG canvas.
- **12-Rule C/C++ Anti-Pattern Scanner (`qnx-ham scan`):** Catches `QNXC001`–`QNXC012` offline with SARIF 2.1.0 and JUnit XML outputs.
- **6-Rule `mkqnximage` / IFS Image Checker (`qnx-ham check-image`):** Audits `system_files.custom` and `.build` manifests (`QNXIMG001`–`QNXIMG006`) before image build with SARIF 2.1.0 and JUnit XML outputs.
- **Multi-RM End-to-End Isolation Proof (`multi_rm_proof.json`):** Auto-generated ADAS 2-RM binaries (`radar_sensor_rm`, `brake_actuator_rm`, fallbacks, clients) run simultaneously on QNX 8.0 QEMU; killing `radar_sensor_rm` via `KILL_ENTITY` heals radar transparently while `brake_actuator_rm` and `brake_safety_monitor` experience zero disruption (`reopen_count == 0`).

### 8. Defense-in-Depth Security Hardening (Target + Host)
- **Compiler & Binary Hardening (`target/Makefile`):** PIE, Full RELRO, `-fstack-protector-strong`, `_FORTIFY_SOURCE=2`, `-Wformat -Wformat-security` on both `gcc_ntox86_64` and `gcc_ntoaarch64le`.
- **QNX Microkernel Least-Privilege (`procmgr_ability` + `ConnectClientInfoExt`):** Drops `PROCMGR_AID_SPAWN` / `FORK` (and `PATHSPACE` on fallback) strictly after HAM condition setup, validates pulse subscriber PIDs, and gates chaos `devctl()`s behind `-F` + root.
- **Authenticated Chaos Agent (`ham_studio_agent`):** Constant-time token auth (`AUTH <token> <CMD>`), strict `[A-Za-z0-9_-]{1,64}` entity validation blocking path traversal on `KILL_ENTITY`, 3-second socket timeouts, and `SIGPIPE` protection.
- **Host & Web Hardening:** Strict YAML identifier/path validation (blocking traversal, injection, ReDoS, and YAML alias bombs via `yaml.scan`), SSRF blocking on LLM base URLs, strict CSP (`style-src 'self' https://fonts.googleapis.com`, `object-src 'none'`, zero `'unsafe-inline'`) & HTTP security headers, streaming-bounded 256 KiB payload limits, API key/Bearer protection and Origin validation across live & MCP endpoints (`/api/live/status`, `/api/live/ham-tree`, `/api/live/inject`, `/api/live/kill-entity`, `/api/synthesize`, `/mcp`), and cryptographic `SHA256SUMS.txt` verification. See [SECURITY.md](../SECURITY.md).

### 9. Design Tradeoffs & Known Limitations
- **Zero-SDP Static Scanner vs. Full Compiler AST (`qnx-ham scan`):** `c_scanner.py` is intentionally built as a zero-dependency lexical/pattern and restricted-AST preflight checker so it executes in milliseconds on standard GitHub Actions runners **without requiring a QNX SDP 8.0 installation or `compile_commands.json`**. Consequently, macro-expanded expressions across separate header files or indirect cross-translation-unit wrappers around `ham_attach_self()` / `procmgr_ability()` are outside its single-file scope; teams with licensed CI build agents can pair `qnx-ham scan` with `qcc -Wall -Wextra -Werror` and future `libclang` AST passes.
- **Black-Box External Supervision Scope (`self_attach: false`):** External HAM supervisors generated via `ham_attach()` / `ham_entity()` reliably detect `CONDABNORMALDEATH` crashes without modifying vendor binaries, but cannot receive internal application heartbeats (`ham_heartbeat()`) unless the supervised binary itself integrates `libham` or exposes an external health endpoint polled by a sidecar watchdog.
- **Static Online Demo Boundary (`docs/demo/`):** The zero-backend GitHub Pages bundle exported by `qnx-ham export-demo` provides full offline replay of all 12 captured QNX 8.0 frames, bundled YAML SPOF audits & one-click repair healing, C/IFS static findings + SARIF downloads, and the 120-trial + 2-RM proof matrix. Live TCP `:5555` chaos injection and arbitrary custom YAML/C editing require running `qnx-ham serve` locally.
