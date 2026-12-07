# QNX-HAM Studio Verification Report: `aegis-telemetry-ha`

- **Generated (UTC):** `2026-12-07T12:51:24.475014+00:00`
- **Target Environment:** `QNX qnx-ham-target 8.0.0 2026/10/30-09:10:05EDT x86pc x86_64 (QEMU x86_64)`
- **Compliance Notice (QDL v7 Section 4.6(i)):** Functional application recovery counts only; zero QNX OS latency benchmarks or cross-OS comparisons.

## Summary Matrix

| Scenario | Trials | Unguarded Baseline Failures | QNX-HAM Managed Passed | Client Crashes | Orphan FDs / Processes |
|---|---:|---:|---:|---:|---:|
| `sigkill_resmgr` (SIGKILL Primary Resource Manager) | 10 | 10/10 | **10/10** | 0 | 0 |
| `sigsegv_resmgr` (SIGSEGV Crash via Native devctl()) | 10 | 10/10 | **10/10** | 0 | 0 |
| `heartbeat_deadlock` (Heartbeat Deadlock (CONDHBEATMISSEDHIGH)) | 10 | 10/10 | **10/10** | 0 | 0 |
| `crash_loop_escalation` (Sliding-Window Crash-Loop Escalation) | 10 | 10/10 | **10/10** | 0 | 0 |
| `kill_ham_guardian` (Kill HAM Itself (Guardian Self-Resurrection)) | 10 | 10/10 | **10/10** | 0 | 0 |
| `procfs_hygiene_audit` (ConnectServerInfo FD Hygiene vs. Naive Leak) | 10 | 10/10 | **10/10** | 0 | 0 |

**Overall Functional Proof:** `60/60` managed self-healing trials passed vs. `60/60` unguarded/FD-leak baseline failures.

## Live Microkernel & Hardening Checks (`15/15` PASS)

- `unit_test_qnx_ha_passed`: **PASS**
- `io_read_valid_json`: **PASS**
- `tcp_unauth_rejected`: **PASS**
- `fault_inject_optin_enforced`: **PASS**
- `agent_auth_enabled`: **PASS**
- `proc_ham_tree_inspected`: **PASS**
- `fd_leak_baseline_proven`: **PASS**
- `pulse_delivery_verified`: **PASS**
- `pulse_wakeup_verified`: **PASS**
- `recovery_cb_gain_synced`: **PASS**
- `condstate_raise_verified`: **PASS**
- `kill_entity_verified`: **PASS**
- `sliding_window_verified`: **PASS**
- `fallback_io_read_valid_json`: **PASS**
- `multi_rm_verified`: **PASS**
