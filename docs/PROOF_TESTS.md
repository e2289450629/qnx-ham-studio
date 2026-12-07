# Reproducible Fault-Injection Proof Tests (QNX OS 8.0 QEMU)

> **QNX Non-Commercial License v7 Section 4.6(i) Compliance Notice:**
> Every test in this suite evaluates **functional recovery behavior of QNX-HAM Studio's own applications** (PID transitions, HAM condition triggers, fallback mode transitions, FD-preserving client reopens, client crash counts, and microkernel open-FD counts via `ConnectServerInfo()`). No QNX OS latency benchmarks or cross-OS performance comparisons are measured or published.

---

## Test Methodology

The proof runner (`host/qnx_ham_studio/verifier.py`, invoked via `qnx-ham run-proof`) boots a real **QNX OS 8.0.0 x86_64** image inside QEMU (`-cpu max`, `2 vCPU`, `2 GB RAM`) with `/system/bin/ham`, `/system/bin/hamctrl`, `/system/lib/libham.so.2`, and the four compiled C11 binaries from `target/`.

It executes two back-to-back phases on the exact same QNX 8.0 guest:

1. **Part A - Unguarded Baseline Contrast (`-U -F` flags, 6 Scenarios x 10 Individual Trials = 60 Live Baseline Trials):**
   Runs `aegis_sensor_rm -U -F` (no HAM registration) and `aegis_ctrl_client -U` (plain POSIX `open()` / `devctl()`, no `dup2()` recovery). Injects each fault class individually across 10 trials per scenario (60 real unguarded trials, zero extrapolation) and asserts that the unguarded stack fails.
2. **Part B - Managed QNX-HAM Studio Stack (6 Scenarios x 10 Trials = 60 Live Managed Trials + Hardening Checks):**
   Verifies live target hardening (`cat /dev/aegis/telemetry` `MsgReply` read handler, unauthenticated TCP rejection, and opt-in `-F` enforcement returning `EPERM` when omitted), then runs `/system/bin/ham -vv` (with automatic Guardian mirroring), `aegis_sensor_rm -F`, `aegis_fallback_ctl` (with `procmgr_ability()` least-privilege lockdown), `aegis_ctrl_client` (FD-preserving `qnx_ha_reopen`), and token-authenticated `ham_studio_agent` (`DCMD_PROC_INFO` + `ConnectServerInfo`).

---

## Six Verified Fault Scenarios

| # | Scenario ID | Injected Fault | Pass Criteria (All Must Hold) |
|---|---|---|---|
| 1 | `sigkill_resmgr` | `kill(rm_pid, SIGKILL)` | New RM PID > 0 and != old PID; RM count == 1; client `crashed == false`; `orig_fd == cur_fd`; `reopen_count` incremented |
| 2 | `sigsegv_resmgr` | Native `devctl(DCMD_AEGIS_TRIGGER_SEGV)` | RM crashes with real `SIGSEGV`; HAM restarts new PID; client survives with `fd_preserved == true` and incremented `reopen_count` |
| 3 | `heartbeat_deadlock` | Native `devctl(DCMD_AEGIS_FREEZE_HB)` | HAM fires `CONDHBEATMISSEDHIGH` after 2 missed 1000 ms beats, delivers `SIGKILL` via `ham_action_notify_signal`, restarts RM; client reconnects transparently |
| 4 | `crash_loop_escalation` | Repeated crashes exceeding bounded `max_restarts` | HAM invokes `ham_action_execute(aegis_fallback_ctl)`; `/dev/aegis/telemetry` serves `mode == "SAFE_FALLBACK"`, `sensor_milli == 0`; client switches cleanly without crashing |
| 5 | `kill_ham_guardian` | `kill(ham_daemon_pid, SIGKILL)` followed by `kill(rm_pid, SIGKILL)` | Guardian PID promotes itself to become the new 8-thread HAM daemon; a brand-new Guardian PID spawns; `/proc/ham` remains active; resurrected HAM recovers the subsequently killed RM |
| 6 | `procfs_hygiene_audit` | 10 consecutive `SIGKILL` recoveries audited via `DCMD_PROC_INFO` + `ConnectServerInfo()` | Exactly 1 HAM, 1 Guardian, 1 RM, 1 client; client open-FD count equals initial baseline (0 leaks); `orig_fd == cur_fd` |

---

## How to Reproduce

### Option A: Verify Recorded QNX 8.0 Evidence Offline (No QNX SDP Required)
```bash
pip install -e "./host[dev]"
qnx-ham check-evidence evidence/qnx800-x86_64-qemu --junit /tmp/proof-junit.xml --markdown /tmp/proof-report.md
cd evidence/qnx800-x86_64-qemu && sha256sum -c SHA256SUMS.txt
```

### Option B: Re-Run All 60 Live Trials Against Your Own QNX 8.0 QEMU VM
```bash
# 1. Source QNX SDP 8.0 and build target binaries
make -C target

# 2. Rebuild mkqnximage with ham + libham.so.2 + target/build/gcc_ntox86_64/*
# (see README.md for local/snippets/system_files.custom)

# 3. Execute all 60 live trials and regenerate evidence + SHA256SUMS.txt
qnx-ham run-proof --trials 10 --vm-dir /path/to/qnx800-ham-qemu --out evidence/qnx800-x86_64-qemu
```

---

## Generated Evidence Artifacts (`evidence/qnx800-x86_64-qemu/`)

- `proof_summary.json`: Machine-readable verdict for all 6 baseline contrasts and 60 managed trials.
- `recorded_timeline.json`: Ordered microkernel snapshots used by the offline Replay Workbench.
- `target_events.jsonl`: Raw lifecycle events written inside QNX 8.0 to `/tmp/aegis_events.jsonl`.
- `ham_daemon_excerpt.log`: Verbatim QNX 8.0 `/tmp/ham.log` excerpt including `Ham: Guardian becoming Ham`.
- `qemu_console.log`: Complete QEMU serial boot and execution log.
- `proof-junit.xml`: CI-compatible JUnit XML test suite output.
- `PROOF_REPORT.md`: Human-readable verification summary table.
- `SHA256SUMS.txt`: Cryptographic integrity manifest across every evidence file.
