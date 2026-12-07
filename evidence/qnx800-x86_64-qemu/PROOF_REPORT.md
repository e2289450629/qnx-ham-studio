# QNX-HAM Studio Verification Report — `aegis-telemetry-ha`

- **Generated (UTC):** `2026-12-07T06:40:13.683801+00:00`
- **Target Environment:** `QNX qnx-ham-target 8.0.0 2026/10/30-09:10:05EDT x86pc x86_64 (QEMU x86_64)`
- **Compliance Notice (QDL v7 Section 4.6(i)):** Functional application recovery counts only; zero QNX OS latency benchmarks or cross-OS comparisons.

## Summary Matrix

| Scenario | Trials | Unguarded Baseline Failures | QNX-HAM Managed Passed | Client Crashes | Orphan FDs / Processes |
|---|---:|---:|---:|---:|---:|
| `sigkill_resmgr` (SIGKILL Primary Resource Manager) | 10 | 10/10 | **10/10** | 0 | 0 |
| `sigsegv_resmgr` (SIGSEGV Crash via Native devctl()) | 10 | 10/10 | **10/10** | 0 | 0 |
| `heartbeat_deadlock` (Heartbeat Deadlock (CONDHBEATMISSEDHIGH)) | 10 | 10/10 | **10/10** | 0 | 0 |
| `crash_loop_escalation` (Bounded Crash-Loop Escalation to SAFE_FALLBACK) | 10 | 10/10 | **10/10** | 0 | 0 |
| `kill_ham_guardian` (Kill HAM Itself (Guardian Self-Resurrection)) | 10 | 10/10 | **10/10** | 0 | 0 |
| `procfs_hygiene_audit` (Microkernel /proc & ConnectServerInfo FD Hygiene) | 10 | 10/10 | **10/10** | 0 | 0 |

**Overall Functional Proof:** `60/60` managed self-healing trials passed vs. `60/60` unguarded baseline client failures.
