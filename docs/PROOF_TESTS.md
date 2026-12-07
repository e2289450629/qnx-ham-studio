# Reproducible Fault-Injection Proof Tests (QNX OS 8.0 QEMU)

> **QNX Non-Commercial License v7 Section 4.6(i) Compliance Notice:**
> Every test in this suite evaluates **functional recovery behavior of QNX-HAM Studio's own applications** (PID transitions, HAM condition triggers, native microkernel pulse delivery & wakeups, recovery callback config sync, fallback mode transitions, multi-RM fault isolation, FD-preserving client reopens, client crash counts, and microkernel open-FD counts via `ConnectServerInfo()`). No QNX OS latency benchmarks or cross-OS performance comparisons are measured or published.

---

## Test Methodology

The proof runner (`host/qnx_ham_studio/verifier.py`, invoked via `qnx-ham run-proof`) boots a real **QNX OS 8.0.0 x86_64** image inside QEMU (`-cpu max`, `2 vCPU`, `2 GB RAM`) with `/system/bin/ham`, `/system/bin/hamctrl`, `/system/lib/libham.so.2`, the five compiled C11 binaries from `target/`, and the six auto-generated ADAS multi-RM binaries from `topologies/adas-multi-rm-ha.yaml`.

It executes three back-to-back phases on the exact same QNX 8.0 guest:

1. **Part A - Scientific Contrast Baselines (6 Scenarios x 10 Individual Trials = 60 Live Baseline Trials):**
   - **Scenarios 1–3 (`unguarded_no_ham`):** Run `aegis_sensor_rm -U -F` and `aegis_ctrl_client -U` across 10 live trials each, proving unguarded crashes kill the control loop (`10/10`) or wedge deadlocked servers permanently (`10/10`).
   - **Scenario 4 (`unbounded_restart_loop_m50`):** Runs HAM + RM with an unbounded restart budget (`-m 50`) across 10 live 2-crash storms, proving it loops endlessly (`gen=21`, `fallback_pid=0`) and **never converges to `SAFE_FALLBACK`** (`10/10` containment failures).
   - **Scenario 5 (`single_supervisor_no_guardian`):** Runs a single-process non-Guardian supervisor monitoring `aegis_sensor_rm`, kills the supervisor first (`kill -9`), then kills `aegis_sensor_rm` — proving permanent loss of self-healing (`10/10`) without QNX HAM Guardian mirroring.
   - **Scenario 6 (`naive_open_without_dup2`, `-L`):** Runs a naive client calling raw `open()` without `close()`/`dup2()` across 10 consecutive kills, proving via `ConnectServerInfo()` that open FDs climb linearly (`4 -> 14`, `fd_preserved == false`).
2. **Part B - Managed QNX-HAM Studio Stack (6 Scenarios x 10 Trials = 60 Live Managed Trials + 15 Live Microkernel & Hardening Checks):**
   - Runs standalone `/system/bin/test_qnx_ha_client` unit tests directly on QNX 8.0;
   - Verifies opt-in `-F` enforcement (`EPERM` when omitted), unauthenticated TCP rejection, `cat /dev/aegis/telemetry` `MsgReply` JSON on primary (`config_gain: 250`) and `SAFE_FALLBACK` (`config_gain: 0`), live `/proc/ham` tree introspection (`4` conditions, `11` actions), native HAM microkernel Pulse delivery (`40` cumulative pulses) and `pthread_cond_timedwait(CLOCK_MONOTONIC)` event-driven wakeups (`30` cumulative wakeups across 30 fault trials), `ham_condition_state()` + `ham_condition_raise()` via `DCMD_AEGIS_RAISE_FAULT` (receiving Pulses `13` & `14`), generic `KILL_ENTITY` + path-traversal rejection, `qnx_ha_set_recovery_cb()` state re-sync, and `CLOCK_MONOTONIC` sliding-window expiry (`-m 1 -w 3`);
   - Executes all 60 managed recovery trials.
3. **Part C - End-to-End Generated Multi-Entity ADAS 2-RM Proof (`multi_rm_proof.json`):**
   - Launches generated `radar_sensor_rm`, `brake_actuator_rm`, `adas_fusion_planner`, and `brake_safety_monitor` simultaneously under HAM;
   - Verifies live `INSPECT_HAM` discovers `entity_count == 2` and reverse-exports a valid 2-RM `ha-topology.yaml` passing all 12 audit rules with `0` errors;
   - Injects generic `KILL_ENTITY radar_sensor_rm` and proves `radar_sensor_rm` self-heals (`4976658 -> 5029906`) with `adas_fusion_planner` recovering (`reopen_count=1`, `recovery_cb_count=1`, `fd_preserved=true`) while `brake_actuator_rm` (`4976660 == 4976660`) and `brake_safety_monitor` (`reopen_count=0`) experience zero interruption;
   - Seals all 9 evidence artifacts in `SHA256SUMS.txt`.

---

## Six Verified Fault Scenarios

| # | Scenario ID | Injected Fault | Pass Criteria (All Must Hold) |
|---|---|---|---|
| 1 | `sigkill_resmgr` | `kill(rm_pid, SIGKILL)` | New RM PID > 0 and != old PID; RM count == 1; client `crashed == false`; `orig_fd == cur_fd`; `reopen_count`, `recovery_cb_count`, `pulse_rx_count`, and `pulse_wakeup_count` incremented; `config_gain == 250` restored |
| 2 | `sigsegv_resmgr` | Native `devctl(DCMD_AEGIS_TRIGGER_SEGV)` | RM crashes with real `SIGSEGV`; HAM restarts new PID and delivers `AEGIS_PULSE_RM_DEATH`; client wakes via condvar and survives with `fd_preserved == true` and `config_gain == 250` |
| 3 | `heartbeat_deadlock` | Native `devctl(DCMD_AEGIS_FREEZE_HB)` | HAM fires `CONDHBEATMISSEDHIGH` after 2 missed 1000 ms beats, sends `AEGIS_PULSE_HB_MISSED` + `SIGKILL`, fires `CONDDEATH` + `AEGIS_PULSE_RM_DEATH`, restarts RM; client reconnects transparently |
| 4 | `crash_loop_escalation` | Repeated crashes inside `CLOCK_MONOTONIC` window (vs. `-m 50` loop baseline + window-expiry proof) | Crashes outside `window_sec` stay `PRIMARY`; rapid crashes exceeding `max_restarts` trigger `ham_action_execute(aegis_fallback_ctl)` serving `mode == "SAFE_FALLBACK"`, `sensor_milli == 0` with zero client crashes |
| 5 | `kill_ham_guardian` | `kill(ham_daemon_pid, SIGKILL)` followed by `kill(rm_pid, SIGKILL)` (vs. no-Guardian baseline) | Guardian PID promotes itself to become the new 8-thread HAM daemon; a brand-new Guardian PID spawns; `/proc/ham` remains active; resurrected HAM recovers the subsequently killed RM |
| 6 | `procfs_hygiene_audit` | 10 consecutive `SIGKILL` recoveries audited via `DCMD_PROC_INFO` + `ConnectServerInfo()` | Exactly 1 HAM, 1 Guardian, 1 RM, 1 client; client open-FD count stays constant (`4`, vs. naive `-L` leak `4 -> 14`); `orig_fd == cur_fd == 3` |

---

## How to Reproduce

### Option A: Verify Recorded QNX 8.0 Evidence Offline (No QNX SDP Required)
```bash
pip install -e "./host[dev]"
qnx-ham check-evidence evidence/qnx800-x86_64-qemu --junit /tmp/proof-junit.xml --markdown /tmp/proof-report.md
cd evidence/qnx800-x86_64-qemu && sha256sum -c SHA256SUMS.txt
```

### Option B: Re-Run All 120 Live Trials + 2-RM Proof Against Your Own QNX 8.0 QEMU VM
```bash
# 1. Source QNX SDP 8.0 and build all 5 target binaries + 6 generated ADAS 2-RM binaries
make -C target
qnx-ham generate topologies/adas-multi-rm-ha.yaml --out /tmp/adas-qnx8
make -C /tmp/adas-qnx8

# 2. Rebuild mkqnximage with ham + libham.so.2 + compiled binaries (verify snippet with qnx-ham check-image)

# 3. Execute all 120 live trials + 15 checks + 2-RM proof and regenerate SHA256SUMS.txt
qnx-ham run-proof --trials 10 --vm-dir /path/to/qnx800-ham-qemu --out evidence/qnx800-x86_64-qemu
```

---

## Generated Evidence Artifacts (`evidence/qnx800-x86_64-qemu/`)

- `proof_summary.json`: Machine-readable verdict for all 60 contrast baselines, 60 managed trials, and 15 live microkernel & hardening checks.
- `multi_rm_proof.json`: End-to-end live QNX 8.0 proof of generated 2-RM ADAS isolation (`radar_sensor_rm` healed while `brake_actuator_rm` & `brake_safety_monitor` stayed uninterrupted) plus reverse-discovered 2-RM YAML audit.
- `ham_tree.json`: Live `/proc/ham` virtual filesystem introspection snapshot (4 conditions, 11 actions, `.info` metadata, live PID, reverse-exported YAML).
- `recorded_timeline.json`: Ordered microkernel snapshots used by the offline Replay Workbench.
- `target_events.jsonl`: Raw lifecycle events written inside QNX 8.0 to `/tmp/aegis_events.jsonl`.
- `ham_daemon_excerpt.log`: Verbatim QNX 8.0 `/tmp/ham.log` excerpt including `CONDSTATE`, `CONDRAISE`, and all 5 pulse deliveries.
- `qemu_console.log`: Complete QEMU serial boot and execution log (with session tokens redacted).
- `proof-junit.xml`: CI-compatible JUnit XML test suite output.
- `PROOF_REPORT.md`: Human-readable verification summary table.
- `SHA256SUMS.txt`: Cryptographic integrity manifest across all 9 evidence files.
