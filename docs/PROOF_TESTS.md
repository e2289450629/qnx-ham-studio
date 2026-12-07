# Reproducible Fault-Injection Proof Tests (QNX OS 8.0 QEMU)

> **QNX Non-Commercial License v7 Section 4.6(i) Compliance Notice:**
> Every test in this suite evaluates **functional recovery behavior of QNX-HAM Studio's own applications** (PID transitions, HAM condition triggers, native microkernel pulse delivery, recovery callback config sync, fallback mode transitions, FD-preserving client reopens, client crash counts, and microkernel open-FD counts via `ConnectServerInfo()`). No QNX OS latency benchmarks or cross-OS performance comparisons are measured or published.

---

## Test Methodology

The proof runner (`host/qnx_ham_studio/verifier.py`, invoked via `qnx-ham run-proof`) boots a real **QNX OS 8.0.0 x86_64** image inside QEMU (`-cpu max`, `2 vCPU`, `2 GB RAM`) with `/system/bin/ham`, `/system/bin/hamctrl`, `/system/lib/libham.so.2`, and the five compiled C11 binaries from `target/`.

It executes two back-to-back phases on the exact same QNX 8.0 guest:

1. **Part A - Unguarded & FD-Leak Contrast Baselines (6 Scenarios x 10 Individual Trials = 60 Live Baseline Trials):**
   - Scenarios 1–5 run `aegis_sensor_rm -U -F` (no HAM registration) and `aegis_ctrl_client -U` (plain POSIX `open()` / `devctl()`, no `dup2()` recovery) across 10 live trials each, proving unguarded crashes kill the control loop or wedge deadlocked servers permanently.
   - Scenario 6 (`procfs_hygiene_audit`) runs a dedicated **naive FD-leak baseline (`aegis_ctrl_client -L`)** under HAM that calls raw `open()` without `close()`/`dup2()` across 10 consecutive kills, proving via `ConnectServerInfo()` that open FDs climb linearly (`4 -> 14`, `fd_preserved == false`).
2. **Part B - Managed QNX-HAM Studio Stack (6 Scenarios x 10 Trials = 60 Live Managed Trials + 11 Live Microkernel & Hardening Checks):**
   - Executes standalone `/system/bin/test_qnx_ha_client` unit tests directly on QNX 8.0;
   - Verifies opt-in `-F` enforcement (`EPERM` when omitted), unauthenticated TCP rejection, `cat /dev/aegis/telemetry` `MsgReply` JSON on primary (`config_gain: 250`) and `SAFE_FALLBACK` (`config_gain: 0`), live `/proc/ham` virtual filesystem introspection (`INSPECT_HAM`), native HAM microkernel Pulse reception (`ChannelCreate` + `MsgReceivePulse`), `qnx_ha_set_recovery_cb()` state re-sync, and `CLOCK_MONOTONIC` sliding-window expiry (`-m 1 -w 3`);
   - Executes all 60 managed recovery trials and seals every log, JSON report, `/proc/ham` tree, and JUnit XML artifact in `SHA256SUMS.txt`.

---

## Six Verified Fault Scenarios

| # | Scenario ID | Injected Fault | Pass Criteria (All Must Hold) |
|---|---|---|---|
| 1 | `sigkill_resmgr` | `kill(rm_pid, SIGKILL)` | New RM PID > 0 and != old PID; RM count == 1; client `crashed == false`; `orig_fd == cur_fd`; `reopen_count`, `recovery_cb_count`, and native `pulse_rx_count` all incremented; `config_gain == 250` restored |
| 2 | `sigsegv_resmgr` | Native `devctl(DCMD_AEGIS_TRIGGER_SEGV)` | RM crashes with real `SIGSEGV`; HAM restarts new PID and delivers `AEGIS_PULSE_RM_DEATH`; client survives with `fd_preserved == true` and `config_gain == 250` |
| 3 | `heartbeat_deadlock` | Native `devctl(DCMD_AEGIS_FREEZE_HB)` | HAM fires `CONDHBEATMISSEDHIGH` after 2 missed 1000 ms beats, sends `AEGIS_PULSE_HB_MISSED` + `SIGKILL`, fires `CONDDEATH` + `AEGIS_PULSE_RM_DEATH`, restarts RM; client reconnects transparently |
| 4 | `crash_loop_escalation` | Repeated crashes inside `CLOCK_MONOTONIC` window (plus window-expiry proof) | Crashes outside `window_sec` stay `PRIMARY`; rapid crashes exceeding `max_restarts` trigger `ham_action_execute(aegis_fallback_ctl)` serving `mode == "SAFE_FALLBACK"`, `sensor_milli == 0` with zero client crashes |
| 5 | `kill_ham_guardian` | `kill(ham_daemon_pid, SIGKILL)` followed by `kill(rm_pid, SIGKILL)` | Guardian PID promotes itself to become the new 8-thread HAM daemon; a brand-new Guardian PID spawns; `/proc/ham` remains active; resurrected HAM recovers the subsequently killed RM |
| 6 | `procfs_hygiene_audit` | 10 consecutive `SIGKILL` recoveries audited via `DCMD_PROC_INFO` + `ConnectServerInfo()` | Exactly 1 HAM, 1 Guardian, 1 RM, 1 client; client open-FD count stays constant (`4`, vs. naive `-L` leak `4 -> 14`); `orig_fd == cur_fd == 3` |

---

## How to Reproduce

### Option A: Verify Recorded QNX 8.0 Evidence Offline (No QNX SDP Required)
```bash
pip install -e "./host[dev]"
qnx-ham check-evidence evidence/qnx800-x86_64-qemu --junit /tmp/proof-junit.xml --markdown /tmp/proof-report.md
cd evidence/qnx800-x86_64-qemu && sha256sum -c SHA256SUMS.txt
```

### Option B: Re-Run All 120 Live Trials Against Your Own QNX 8.0 QEMU VM
```bash
# 1. Source QNX SDP 8.0 and build all 5 target binaries
make -C target

# 2. Rebuild mkqnximage with ham + libham.so.2 + target/build/gcc_ntox86_64/*
# (see README.md for local/snippets/system_files.custom)

# 3. Execute all 120 live trials and regenerate evidence + SHA256SUMS.txt
qnx-ham run-proof --trials 10 --vm-dir /path/to/qnx800-ham-qemu --out evidence/qnx800-x86_64-qemu
```

---

## Generated Evidence Artifacts (`evidence/qnx800-x86_64-qemu/`)

- `proof_summary.json`: Machine-readable verdict for all 60 baseline contrasts, 60 managed trials, and 11 live microkernel & hardening checks.
- `ham_tree.json`: Live `/proc/ham` virtual filesystem introspection snapshot (`.info` metadata + entities/conditions/actions + reverse-exported YAML).
- `recorded_timeline.json`: Ordered microkernel snapshots (including live Pulse counts and recovery callback counts) used by the offline Replay Workbench.
- `target_events.jsonl`: Raw lifecycle events written inside QNX 8.0 to `/tmp/aegis_events.jsonl`.
- `ham_daemon_excerpt.log`: Verbatim QNX 8.0 `/tmp/ham.log` excerpt including `Ham: Guardian becoming Ham`.
- `qemu_console.log`: Complete QEMU serial boot and execution log (with session tokens redacted).
- `proof-junit.xml`: CI-compatible JUnit XML test suite output.
- `PROOF_REPORT.md`: Human-readable verification summary table.
- `SHA256SUMS.txt`: Cryptographic integrity manifest across every evidence file.
