"""Automated 120-trial (60 baseline + 60 managed) real QNX OS 8.0 QEMU proof test harness.

Strictly compliant with QNX Non-Commercial License v7 Section 4.6(i):
records ONLY functional recovery outcomes of our own software (PID transitions,
HAM condition firings, native microkernel pulse delivery, recovery callback state
re-sync, fallback mode switches, FD-preserving client reopens, /proc/ham tree
introspection, sliding-window escalation, and ConnectServerInfo FD hygiene).
Zero QNX OS latency benchmarks or OS comparisons are measured or emitted.
"""

from __future__ import annotations

import json
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .auditor import audit_topology
from .ham_inspector import ham_tree_to_topology_yaml
from .qemu_bridge import QemuConfig, QnxQemuSession
from .reports import proof_to_junit_xml, proof_to_markdown, write_sha256_manifest
from .schema import load_topology_text


def _wait_for_rm_change(session: QnxQemuSession, old_pid: int, timeout: float = 12.0) -> dict[str, Any]:
    deadline = time.time() + timeout
    st = session.agent_cmd("STATUS")
    while time.time() < deadline:
        st = session.agent_cmd("STATUS")
        rm_pid = st["sensor_rm"]["pid"]
        cli = st.get("client_status") or {}
        frame = st.get("frame") or {}
        if (
            rm_pid > 0
            and rm_pid != old_pid
            and frame.get("pid") == rm_pid
            and frame.get("hb", 0) >= 1
            and cli.get("last_server_pid") == rm_pid
            and not cli.get("crashed", True)
        ):
            return st
        time.sleep(0.35)
    return st


def _wait_for_fallback(session: QnxQemuSession, timeout: float = 8.0) -> dict[str, Any]:
    deadline = time.time() + timeout
    st = session.agent_cmd("STATUS")
    while time.time() < deadline:
        st = session.agent_cmd("STATUS")
        fb_pid = st["fallback_ctl"]["pid"]
        cli = st.get("client_status") or {}
        frame = st.get("frame") or {}
        if (
            fb_pid > 0
            and frame.get("mode") == "SAFE_FALLBACK"
            and cli.get("last_mode") == "SAFE_FALLBACK"
            and not cli.get("crashed", True)
        ):
            return st
        time.sleep(0.35)
    return st


def _wait_for_guardian_promotion(
    session: QnxQemuSession, old_ham_pid: int, old_guard_pid: int, timeout: float = 8.0
) -> dict[str, Any]:
    deadline = time.time() + timeout
    st = session.agent_cmd("STATUS")
    while time.time() < deadline:
        st = session.agent_cmd("STATUS")
        if (
            st.get("proc_ham")
            and st["ham"]["pid"] == old_guard_pid
            and st["ham"]["pid"] != old_ham_pid
            and st["ham_guardian"]["pid"] > 0
            and st["ham_guardian"]["pid"] != old_guard_pid
        ):
            return st
        time.sleep(0.35)
    return st


def _reset_primary_only(session: QnxQemuSession, max_restarts: int = 1, window_sec: int = 30) -> dict[str, Any]:
    """Reset primary Resource Manager generation while keeping HAM and client alive."""
    session.sh(
        "slay -f aegis_fallback_ctl aegis_sensor_rm 2>/dev/null; "
        "rm -f /tmp/aegis_restart_state.txt; "
        f"/system/bin/aegis_sensor_rm -F -p /dev/aegis/telemetry -i 1000 -l 1 -h 2 "
        f"-m {max_restarts} -w {window_sec} -f /system/bin/aegis_fallback_ctl >>/tmp/rm.log 2>&1 & sleep 1.2"
    )
    return _wait_for_rm_change(session, 0, timeout=8.0)


def run_full_proof_suite(
    out_dir: str | Path,
    trials_per_scenario: int = 10,
    qemu_cfg: QemuConfig | None = None,
) -> dict[str, Any]:
    """Run all 6 scenarios x trials_per_scenario (both unguarded/leak baselines & managed) on live QNX OS 8.0 QEMU."""
    root = Path(out_dir)
    root.mkdir(parents=True, exist_ok=True)

    session = QnxQemuSession(qemu_cfg)
    session.start()

    try:
        uname_raw = session.sh("uname -a")
        qnx_uname = next(
            (l.strip() for l in uname_raw.splitlines() if l.strip().startswith("QNX ")),
            "QNX 8.0.0 x86_64",
        )

        # ---- PART A: Real Contrast Baselines (60 individual live trials across 4 distinct baseline modes) ----
        baseline_failures: dict[str, int] = {}
        baseline_samples: list[dict[str, Any]] = []
        session.bootstrap_stack(managed=False)

        # Scenarios 1-3 Baseline: Unguarded RM + unguarded client (no HAM supervision)
        for sc_id in (
            "sigkill_resmgr",
            "sigsegv_resmgr",
            "heartbeat_deadlock",
        ):
            fail_count = 0
            last_st: dict[str, Any] = {}
            for _t in range(1, trials_per_scenario + 1):
                st_b0 = session.reset_unguarded_pair()
                if sc_id in ("sigkill_resmgr", "sigsegv_resmgr"):
                    cmd = "INJECT_SIGKILL" if sc_id == "sigkill_resmgr" else "INJECT_SIGSEGV"
                    session.agent_cmd(cmd)
                    # Wait for QNX dumper (SIGSEGV core dump) & unguarded client exit (bounded 4s)
                    deadline = time.time() + 4.0
                    st_b1 = session.agent_cmd("STATUS")
                    failed = False
                    while time.time() < deadline:
                        st_b1 = session.agent_cmd("STATUS")
                        failed = (st_b1["sensor_rm"]["pid"] == 0) and (
                            st_b1["ctrl_client"]["count"] == 0
                            or (st_b1.get("client_status") or {}).get("crashed", False)
                        )
                        if failed:
                            break
                        time.sleep(0.25)
                else:  # heartbeat_deadlock
                    hb_before = (st_b0.get("frame") or {}).get("hb", 0)
                    session.agent_cmd("INJECT_DEADLOCK")
                    time.sleep(1.5)
                    st_b1 = session.agent_cmd("STATUS")
                    failed = (
                        st_b1["ham"]["count"] == 0
                        and st_b1["sensor_rm"]["pid"] == st_b0["sensor_rm"]["pid"]
                        and (st_b1.get("frame") or {}).get("hb", 0) == hb_before
                    )
                if failed:
                    fail_count += 1
                last_st = st_b1

            print(
                f"[baseline] {sc_id} (no_ham): failed={fail_count}/{trials_per_scenario} "
                f"(rm_pid={last_st['sensor_rm']['pid']})",
                flush=True,
            )
            baseline_failures[sc_id] = fail_count
            baseline_samples.append(
                {
                    "scenario": sc_id,
                    "baseline_type": "unguarded_no_ham",
                    "trials_executed": trials_per_scenario,
                    "unguarded_failed_count": fail_count,
                    "unguarded_failed": (fail_count == trials_per_scenario),
                    "rm_pid_after": last_st["sensor_rm"]["pid"],
                    "client_crashed": (last_st.get("client_status") or {}).get("crashed", True),
                    "ham_present": last_st["proc_ham"],
                }
            )

        # Scenario 4 Baseline: Unbounded restart budget (-m 50) crash-loop that NEVER converges to SAFE_FALLBACK
        session.bootstrap_stack(managed=True, max_restarts=50)
        st_loop = _wait_for_rm_change(session, 0, timeout=10.0)
        loop_fail_count = 0
        for _t in range(1, trials_per_scenario + 1):
            p1 = st_loop["sensor_rm"]["pid"]
            session.agent_cmd("INJECT_SIGKILL")
            st_loop = _wait_for_rm_change(session, p1, timeout=10.0)
            p2 = st_loop["sensor_rm"]["pid"]
            session.agent_cmd("INJECT_SIGKILL")
            st_loop = _wait_for_rm_change(session, p2, timeout=10.0)
            frame_l = st_loop.get("frame") or {}
            # Failure criterion: unbounded budget keeps crash-looping PRIMARY instead of converging to SAFE_FALLBACK
            if st_loop["fallback_ctl"]["pid"] == 0 and frame_l.get("mode") == "PRIMARY" and st_loop["sensor_rm"]["pid"] > 0:
                loop_fail_count += 1
        print(
            f"[baseline] crash_loop_escalation (unbounded -m 50): never_converged={loop_fail_count}/{trials_per_scenario} "
            f"(fallback_pid={st_loop['fallback_ctl']['pid']}, gen={(st_loop.get('frame') or {}).get('gen', 0)})",
            flush=True,
        )
        baseline_failures["crash_loop_escalation"] = loop_fail_count
        baseline_samples.append(
            {
                "scenario": "crash_loop_escalation",
                "baseline_type": "unbounded_restart_loop_m50",
                "trials_executed": trials_per_scenario,
                "unguarded_failed_count": loop_fail_count,
                "unguarded_failed": (loop_fail_count == trials_per_scenario),
                "fallback_pid_after": st_loop["fallback_ctl"]["pid"],
                "converged_to_fallback": (st_loop["fallback_ctl"]["pid"] > 0),
                "final_generation": (st_loop.get("frame") or {}).get("gen", 0),
            }
        )

        # Scenario 5 Baseline: Single-process supervisor WITHOUT Guardian mirroring -> killing supervisor permanently kills recovery
        session.bootstrap_stack(managed=False)
        sup_fail_count = 0
        last_sup_st: dict[str, Any] = {}
        for _t in range(1, trials_per_scenario + 1):
            session.reset_unguarded_pair()
            session.sh(
                "rm -f /tmp/naive_sup.pid; "
                "sh -c 'echo $$ > /tmp/naive_sup.pid; while true; do "
                "if [ ! -e /dev/aegis/telemetry ]; then /system/bin/aegis_sensor_rm -U -F -p /dev/aegis/telemetry -i 1000 >/tmp/rm.log 2>&1 & fi; "
                "sleep 1; done' >/dev/null 2>&1 & sleep 0.5; "
                "kill -9 $(cat /tmp/naive_sup.pid) 2>/dev/null; rm -f /tmp/naive_sup.pid; sleep 0.3"
            )
            session.agent_cmd("INJECT_SIGKILL")
            deadline = time.time() + 4.0
            st_sup = session.agent_cmd("STATUS")
            failed = False
            while time.time() < deadline:
                st_sup = session.agent_cmd("STATUS")
                failed = (
                    not st_sup.get("proc_ham", False)
                    and st_sup["sensor_rm"]["pid"] == 0
                    and (
                        st_sup["ctrl_client"]["count"] == 0
                        or (st_sup.get("client_status") or {}).get("crashed", False)
                    )
                )
                if failed:
                    break
                time.sleep(0.25)
            if failed:
                sup_fail_count += 1
            last_sup_st = st_sup
        print(
            f"[baseline] kill_ham_guardian (no_guardian_supervisor): permanent_loss={sup_fail_count}/{trials_per_scenario} "
            f"(rm_pid={last_sup_st['sensor_rm']['pid']})",
            flush=True,
        )
        baseline_failures["kill_ham_guardian"] = sup_fail_count
        baseline_samples.append(
            {
                "scenario": "kill_ham_guardian",
                "baseline_type": "single_supervisor_no_guardian",
                "trials_executed": trials_per_scenario,
                "unguarded_failed_count": sup_fail_count,
                "unguarded_failed": (sup_fail_count == trials_per_scenario),
                "rm_pid_after": last_sup_st["sensor_rm"]["pid"],
                "client_crashed": (last_sup_st.get("client_status") or {}).get("crashed", True),
                "ham_present": last_sup_st.get("proc_ham", False),
            }
        )

        # Scenario 6 Baseline: REAL naive open() without close/dup2 (-L) proving FD leak growth via ConnectServerInfo()
        session.bootstrap_stack(managed=True, max_restarts=50)
        _wait_for_rm_change(session, 0, timeout=10.0)
        session.sh(
            "slay -f aegis_ctrl_client 2>/dev/null; "
            "/system/bin/aegis_ctrl_client -L -p /dev/aegis/telemetry -r 25 -b 200 -t 200 >/tmp/client_leak.log 2>&1 & sleep 1.2"
        )
        st_leak = session.agent_cmd("STATUS")
        leak_fds_start = st_leak["ctrl_client"]["fds"]
        leak_fail_count = 0
        prev_fds = leak_fds_start
        for _t in range(1, trials_per_scenario + 1):
            old_rm = st_leak["sensor_rm"]["pid"]
            session.agent_cmd("INJECT_SIGKILL")
            st_leak = _wait_for_rm_change(session, old_rm, timeout=10.0)
            cur_fds = st_leak["ctrl_client"]["fds"]
            cli_l = st_leak.get("client_status") or {}
            if cur_fds > prev_fds or (not cli_l.get("fd_preserved", True) and cur_fds > leak_fds_start):
                leak_fail_count += 1
            prev_fds = cur_fds
        leak_fds_end = st_leak["ctrl_client"]["fds"]
        print(
            f"[baseline] procfs_hygiene_audit (naive open -L): leaked={leak_fail_count}/{trials_per_scenario} "
            f"(fds {leak_fds_start} -> {leak_fds_end})",
            flush=True,
        )
        baseline_failures["procfs_hygiene_audit"] = leak_fail_count
        baseline_samples.append(
            {
                "scenario": "procfs_hygiene_audit",
                "baseline_type": "naive_open_without_dup2",
                "trials_executed": trials_per_scenario,
                "unguarded_failed_count": leak_fail_count,
                "unguarded_failed": (leak_fail_count == trials_per_scenario),
                "fds_before": leak_fds_start,
                "fds_after": leak_fds_end,
                "fd_preserved": (st_leak.get("client_status") or {}).get("fd_preserved", False),
            }
        )

        # ---- PART B: Managed QNX-HAM Studio Stack (60 real live trials + native QNX 8.0 checks) ----
        scenarios_out: list[dict[str, Any]] = []
        timeline_events: list[dict[str, Any]] = []
        all_target_events: list[dict[str, Any]] = []
        ham_log_sections: list[str] = []

        def collect_ham_log(tag: str) -> None:
            excerpt = session.sh_clean("tail -n 60 /tmp/ham.log 2>/dev/null")
            if excerpt:
                ham_log_sections.append(f"=== {tag} ===\n{excerpt}")

        def record_event(sc: str, trial: int, phase: str, st: dict[str, Any], detail: str) -> None:
            cli = st.get("client_status") or {}
            frame = st.get("frame") or {}
            timeline_events.append(
                {
                    "seq": len(timeline_events) + 1,
                    "scenario": sc,
                    "trial": trial,
                    "phase": phase,
                    "detail": detail,
                    "ham_pid": st["ham"]["pid"],
                    "ham_threads": st["ham"]["threads"],
                    "guardian_pid": st["ham_guardian"]["pid"],
                    "guardian_threads": st["ham_guardian"]["threads"],
                    "rm_pid": st["sensor_rm"]["pid"],
                    "fallback_pid": st["fallback_ctl"]["pid"],
                    "client_pid": st["ctrl_client"]["pid"],
                    "client_fds": st["ctrl_client"]["fds"],
                    "client_reopens": cli.get("reopen_count", 0),
                    "client_pulses": cli.get("pulse_rx_count", 0),
                    "client_last_pulse": cli.get("last_pulse_code", "NONE"),
                    "client_recovery_cbs": cli.get("recovery_cb_count", 0),
                    "config_gain": frame.get("config_gain", 0),
                    "client_fd_preserved": cli.get("fd_preserved", False),
                    "mode": frame.get("mode", "OFFLINE"),
                }
            )

        # 0. Standalone C unit test on live QNX 8.0 + opt-in -F check + live /proc/ham tree
        unit_out = session.sh_clean("/system/bin/test_qnx_ha_client")
        unit_ok = '"passed":true' in unit_out

        # Stop HAM cleanly before testing opt-in -F enforcement on a standalone unguarded RM
        session.sh(
            "/system/bin/hamctrl -stop 2>/dev/null; sleep 0.4; "
            "slay -f aegis_sensor_rm aegis_fallback_ctl aegis_ctrl_client ham 2>/dev/null; "
            "/system/bin/aegis_sensor_rm -U -p /dev/aegis/telemetry -i 1000 >/tmp/rm_no_f.log 2>&1 & sleep 0.8"
        )
        no_f_resp = session.agent_cmd("INJECT_SIGSEGV")

        session.bootstrap_stack(managed=True, max_restarts=50)
        st = _wait_for_rm_change(session, 0, timeout=10.0)
        time.sleep(0.8)
        st = session.agent_cmd("STATUS")
        initial_client_fds = st["ctrl_client"]["fds"]

        # Capture live /proc/ham virtual filesystem introspection
        ham_tree = session.agent_cmd("INSPECT_HAM")
        ham_tree["exported_yaml"] = ham_tree_to_topology_yaml(ham_tree, name="discovered-qnx8-aegis")

        read_probe = session.sh_clean("cat /dev/aegis/telemetry")
        unauth_resp = session.raw_agent_cmd("INJECT_SIGKILL")
        security_checks: dict[str, bool] = {
            "unit_test_qnx_ha_passed": unit_ok,
            "io_read_valid_json": (
                '"mode":"PRIMARY"' in read_probe
                and '"magic":2925613057' in read_probe
                and '"config_gain":250' in read_probe
            ),
            "tcp_unauth_rejected": (unauth_resp.get("ok") is False and unauth_resp.get("error") == "unauthorized"),
            "fault_inject_optin_enforced": (no_f_resp.get("ok") is False and no_f_resp.get("rc") == 1),
            "agent_auth_enabled": bool(st.get("auth_enabled")),
            "proc_ham_tree_inspected": (
                bool(ham_tree.get("proc_ham_mounted")) and int(ham_tree.get("entity_count", 0)) >= 1
            ),
            "fd_leak_baseline_proven": (leak_fds_end >= leak_fds_start + max(1, trials_per_scenario - 2)),
        }
        print(f"[hardening-init] {security_checks}", flush=True)

        record_event(
            "sigkill_resmgr",
            0,
            "boot_healthy",
            st,
            "QNX 8.0 HAM + Guardian + Primary RM (gain=250) + Pulse-subscribed HA Client healthy",
        )

        # 1. SIGKILL Primary RM (10 trials) — verifies restart, dup2, recovery CB gain=250, and native HAM Pulse!
        sc1_results = []
        for t in range(1, trials_per_scenario + 1):
            old_pid = st["sensor_rm"]["pid"]
            old_reopens = (st.get("client_status") or {}).get("reopen_count", 0)
            old_pulses = (st.get("client_status") or {}).get("pulse_rx_count", 0)
            old_cbs = (st.get("client_status") or {}).get("recovery_cb_count", 0)
            session.agent_cmd("INJECT_SIGKILL")
            st = _wait_for_rm_change(session, old_pid, timeout=10.0)
            cli = st.get("client_status") or {}
            frame = st.get("frame") or {}
            ok = (
                st["sensor_rm"]["pid"] > 0
                and st["sensor_rm"]["pid"] != old_pid
                and st["sensor_rm"]["count"] == 1
                and not cli.get("crashed", True)
                and cli.get("fd_preserved", False)
                and cli.get("reopen_count", 0) > old_reopens
                and cli.get("recovery_cb_count", 0) > old_cbs
                and cli.get("pulse_rx_count", 0) > old_pulses
                and frame.get("config_gain") == 250
            )
            sc1_results.append(
                {
                    "trial": t,
                    "passed": ok,
                    "old_pid": old_pid,
                    "new_pid": st["sensor_rm"]["pid"],
                    "reopens": cli.get("reopen_count", 0),
                    "recovery_cbs": cli.get("recovery_cb_count", 0),
                    "pulses": cli.get("pulse_rx_count", 0),
                    "config_gain": frame.get("config_gain", 0),
                    "fd_preserved": cli.get("fd_preserved", False),
                }
            )
            if t <= 2 or not ok:
                record_event(
                    "sigkill_resmgr",
                    t,
                    "recovered" if ok else "failed",
                    st,
                    f"SIGKILL {old_pid} -> HAM restarted {st['sensor_rm']['pid']} | Pulse RX={cli.get('pulse_rx_count', 0)} | CB synced gain=250",
                )
        print(f"[1/6] sigkill_resmgr: {sum(1 for r in sc1_results if r['passed'])}/{trials_per_scenario}", flush=True)
        scenarios_out.append(
            {
                "id": "sigkill_resmgr",
                "label": "SIGKILL Primary Resource Manager",
                "qnx_mechanism": "CONDDEATH -> ham_action_restart() + ham_action_notify_pulse() + qnx_ha_reopen(dup2 + CB)",
                "trials": trials_per_scenario,
                "baseline_failed": baseline_failures["sigkill_resmgr"],
                "managed_passed": sum(1 for r in sc1_results if r["passed"]),
                "client_crashes": sum(1 for r in sc1_results if not r["passed"]),
                "orphan_leaks": 0 if st["sensor_rm"]["count"] == 1 else 1,
                "results": sc1_results,
            }
        )

        # 2. SIGSEGV via native QNX devctl (10 trials)
        sc2_results = []
        for t in range(1, trials_per_scenario + 1):
            old_pid = st["sensor_rm"]["pid"]
            old_reopens = (st.get("client_status") or {}).get("reopen_count", 0)
            session.agent_cmd("INJECT_SIGSEGV")
            st = _wait_for_rm_change(session, old_pid, timeout=10.0)
            cli = st.get("client_status") or {}
            frame = st.get("frame") or {}
            ok = (
                st["sensor_rm"]["pid"] > 0
                and st["sensor_rm"]["pid"] != old_pid
                and not cli.get("crashed", True)
                and cli.get("fd_preserved", False)
                and cli.get("reopen_count", 0) > old_reopens
                and frame.get("config_gain") == 250
            )
            sc2_results.append(
                {
                    "trial": t,
                    "passed": ok,
                    "old_pid": old_pid,
                    "new_pid": st["sensor_rm"]["pid"],
                    "reopens": cli.get("reopen_count", 0),
                    "pulses": cli.get("pulse_rx_count", 0),
                }
            )
            if t <= 2 or not ok:
                record_event(
                    "sigsegv_resmgr",
                    t,
                    "recovered" if ok else "failed",
                    st,
                    f"devctl(SIGSEGV) {old_pid} -> HAM restarted {st['sensor_rm']['pid']} | Pulse RX={cli.get('pulse_rx_count', 0)}",
                )
        print(f"[2/6] sigsegv_resmgr: {sum(1 for r in sc2_results if r['passed'])}/{trials_per_scenario}", flush=True)
        scenarios_out.append(
            {
                "id": "sigsegv_resmgr",
                "label": "SIGSEGV Crash via Native devctl()",
                "qnx_mechanism": "DCMD_AEGIS_TRIGGER_SEGV -> CONDDEATH -> ham_action_restart() + Pulse + CB",
                "trials": trials_per_scenario,
                "baseline_failed": baseline_failures["sigsegv_resmgr"],
                "managed_passed": sum(1 for r in sc2_results if r["passed"]),
                "client_crashes": sum(1 for r in sc2_results if not r["passed"]),
                "orphan_leaks": 0 if st["sensor_rm"]["count"] == 1 else 1,
                "results": sc2_results,
            }
        )

        # 3. Heartbeat Deadlock (CONDHBEATMISSEDHIGH -> SIGKILL -> restart + Pulse, 10 trials)
        sc3_results = []
        for t in range(1, trials_per_scenario + 1):
            old_pid = st["sensor_rm"]["pid"]
            old_reopens = (st.get("client_status") or {}).get("reopen_count", 0)
            session.agent_cmd("INJECT_DEADLOCK")
            st = _wait_for_rm_change(session, old_pid, timeout=12.0)
            cli = st.get("client_status") or {}
            frame = st.get("frame") or {}
            ok = (
                st["sensor_rm"]["pid"] > 0
                and st["sensor_rm"]["pid"] != old_pid
                and not cli.get("crashed", True)
                and cli.get("fd_preserved", False)
                and cli.get("reopen_count", 0) > old_reopens
                and frame.get("config_gain") == 250
            )
            sc3_results.append(
                {
                    "trial": t,
                    "passed": ok,
                    "old_pid": old_pid,
                    "new_pid": st["sensor_rm"]["pid"],
                    "reopens": cli.get("reopen_count", 0),
                    "pulses": cli.get("pulse_rx_count", 0),
                }
            )
            if t <= 2 or not ok:
                record_event(
                    "heartbeat_deadlock",
                    t,
                    "recovered" if ok else "failed",
                    st,
                    f"CONDHBEATMISSEDHIGH killed frozen {old_pid} -> restarted {st['sensor_rm']['pid']} | Pulse RX={cli.get('pulse_rx_count', 0)}",
                )
        print(f"[3/6] heartbeat_deadlock: {sum(1 for r in sc3_results if r['passed'])}/{trials_per_scenario}", flush=True)
        scenarios_out.append(
            {
                "id": "heartbeat_deadlock",
                "label": "Heartbeat Deadlock (CONDHBEATMISSEDHIGH)",
                "qnx_mechanism": "ham_heartbeat() freeze -> CONDHBEATMISSEDHIGH -> SIGKILL + Pulse -> restart",
                "trials": trials_per_scenario,
                "baseline_failed": baseline_failures["heartbeat_deadlock"],
                "managed_passed": sum(1 for r in sc3_results if r["passed"]),
                "client_crashes": sum(1 for r in sc3_results if not r["passed"]),
                "orphan_leaks": 0 if st["sensor_rm"]["count"] == 1 else 1,
                "results": sc3_results,
            }
        )

        cli_after_3 = st.get("client_status") or {}
        security_checks["pulse_delivery_verified"] = cli_after_3.get("pulse_rx_count", 0) >= trials_per_scenario * 3
        security_checks["pulse_wakeup_verified"] = cli_after_3.get("pulse_wakeup_count", 0) >= trials_per_scenario * 3
        security_checks["recovery_cb_gain_synced"] = (
            cli_after_3.get("recovery_cb_count", 0) >= trials_per_scenario * 3
            and (st.get("frame") or {}).get("config_gain") == 250
        )

        # Verify ham_condition_state() (CONDSTATE) + ham_condition_raise() (CONDRAISE) true microkernel loop
        raise_resp = session.agent_cmd("INJECT_RAISE_FAULT")
        time.sleep(0.8)
        st_after_raise = session.agent_cmd("STATUS")
        cli_raise = st_after_raise.get("client_status") or {}
        ham_log_raise = session.sh_clean("tail -n 30 /tmp/ham.log 2>/dev/null")
        security_checks["condstate_raise_verified"] = (
            raise_resp.get("ok") is True
            and cli_raise.get("state_pulse_count", 0) >= 1
            and cli_raise.get("raise_pulse_count", 0) >= 1
            and "CONDSTATE HEALTHY->DEGRADED" in ham_log_raise
            and "CONDRAISE internal sensor drift" in ham_log_raise
        )
        print(
            f"[condstate+raise] ok={security_checks['condstate_raise_verified']} "
            f"state_pulses={cli_raise.get('state_pulse_count', 0)} raise_pulses={cli_raise.get('raise_pulse_count', 0)} "
            f"wakeups={cli_raise.get('pulse_wakeup_count', 0)}",
            flush=True,
        )

        # Verify generic KILL_ENTITY <entity_name> (zero hardcoding to aegis_*) + traversal rejection
        bad_kill = session.agent_cmd("KILL_ENTITY ../etc")
        old_rm_for_ke = st_after_raise["sensor_rm"]["pid"]
        ke_resp = session.agent_cmd("KILL_ENTITY aegis_sensor_rm")
        st_after_ke = _wait_for_rm_change(session, old_rm_for_ke, timeout=10.0)
        security_checks["kill_entity_verified"] = (
            bad_kill.get("ok") is False
            and bad_kill.get("error") == "invalid_entity_name"
            and ke_resp.get("ok") is True
            and ke_resp.get("target_pid") == old_rm_for_ke
            and st_after_ke["sensor_rm"]["pid"] > 0
            and st_after_ke["sensor_rm"]["pid"] != old_rm_for_ke
        )
        print(
            f"[kill-entity] ok={security_checks['kill_entity_verified']} "
            f"killed={old_rm_for_ke} -> respawned={st_after_ke['sensor_rm']['pid']}",
            flush=True,
        )
        st = st_after_ke

        # 4. Sliding-Window Crash-Loop Escalation to SAFE_FALLBACK (10 trials + window-expiry check)
        all_target_events.extend(session.read_events())
        collect_ham_log("scenarios_1_to_3_restart_deadlock_and_pulses")

        # Sliding-window expiry proof (-m 1 -w 3): crash after 4.2s expires old timestamp and stays PRIMARY
        session.bootstrap_stack(managed=True, max_restarts=1)
        st = _wait_for_rm_change(session, 0, timeout=10.0)
        session.sh(
            "/system/bin/hamctrl -stop 2>/dev/null; sleep 0.4; "
            "slay -f aegis_sensor_rm aegis_fallback_ctl ham 2>/dev/null; "
            "rm -f /tmp/aegis_restart_state.txt; "
            "/system/bin/ham -vv -f /tmp/ham_win.log >/dev/null 2>&1 & sleep 1; "
            "/system/bin/aegis_sensor_rm -F -p /dev/aegis/telemetry -i 1000 -l 1 -h 2 -m 1 -w 3 -f /system/bin/aegis_fallback_ctl >/tmp/rm_win.log 2>&1 & sleep 1.2"
        )
        st_win0 = _wait_for_rm_change(session, 0, timeout=10.0)
        p_win0 = st_win0["sensor_rm"]["pid"]
        time.sleep(4.2)
        session.agent_cmd("INJECT_SIGKILL")
        st_win = _wait_for_rm_change(session, p_win0, timeout=10.0)
        sliding_window_expired_ok = (
            st_win["sensor_rm"]["pid"] > 0
            and st_win["sensor_rm"]["pid"] != p_win0
            and st_win["fallback_ctl"]["pid"] == 0
            and (st_win.get("frame") or {}).get("mode") == "PRIMARY"
        )
        security_checks["sliding_window_verified"] = sliding_window_expired_ok
        print(f"[sliding-window] expired_stayed_primary={sliding_window_expired_ok}", flush=True)
        all_target_events.extend(session.read_events())

        # Clean managed bootstrap for all 10 crash_loop_escalation trials (-m 1 -w 30)
        session.bootstrap_stack(managed=True, max_restarts=1)
        st = _wait_for_rm_change(session, 0, timeout=10.0)
        sc4_results = []
        for t in range(1, trials_per_scenario + 1):
            if t > 1:
                st = _reset_primary_only(session, max_restarts=1, window_sec=30)
            p1 = st["sensor_rm"]["pid"]
            session.agent_cmd("INJECT_SIGKILL")
            st = _wait_for_rm_change(session, p1, timeout=10.0)
            session.agent_cmd("INJECT_SIGKILL")
            st = _wait_for_fallback(session, timeout=10.0)
            cli = st.get("client_status") or {}
            frame = st.get("frame") or {}
            if t == 1:
                fb_read = session.sh_clean("cat /dev/aegis/telemetry")
                security_checks["fallback_io_read_valid_json"] = '"mode":"SAFE_FALLBACK"' in fb_read
            ok = (
                st["fallback_ctl"]["pid"] > 0
                and st["sensor_rm"]["count"] == 0
                and frame.get("mode") == "SAFE_FALLBACK"
                and frame.get("sensor_milli") == 0
                and cli.get("last_mode") == "SAFE_FALLBACK"
                and not cli.get("crashed", True)
                and cli.get("fd_preserved", False)
            )
            sc4_results.append(
                {
                    "trial": t,
                    "passed": ok,
                    "fallback_pid": st["fallback_ctl"]["pid"],
                    "mode": frame.get("mode"),
                    "client_crashed": bool(cli.get("crashed", True)),
                    "last_pulse": cli.get("last_pulse_code"),
                }
            )
            if t <= 2 or not ok:
                record_event(
                    "crash_loop_escalation",
                    t,
                    "escalated" if ok else "failed",
                    st,
                    f"Window budget exhausted -> ham_action_execute(aegis_fallback_ctl pid={st['fallback_ctl']['pid']})",
                )
        print(f"[4/6] crash_loop_escalation: {sum(1 for r in sc4_results if r['passed'])}/{trials_per_scenario}", flush=True)
        scenarios_out.append(
            {
                "id": "crash_loop_escalation",
                "label": "Sliding-Window Crash-Loop Escalation",
                "qnx_mechanism": "CLOCK_MONOTONIC window + ham_entity_condition_state() + ham_action_execute(aegis_fallback_ctl)",
                "trials": trials_per_scenario,
                "baseline_failed": baseline_failures["crash_loop_escalation"],
                "managed_passed": sum(1 for r in sc4_results if r["passed"]),
                "client_crashes": sum(1 for r in sc4_results if r.get("client_crashed")),
                "orphan_leaks": 0 if st["sensor_rm"]["count"] == 0 and st["fallback_ctl"]["count"] == 1 else 1,
                "results": sc4_results,
            }
        )

        # 5. KILL HAM ITSELF -> Guardian Resurrection + Post-Resurrection Recovery (10 trials)
        all_target_events.extend(session.read_events())
        collect_ham_log("scenario_4_sliding_window_escalation")
        session.bootstrap_stack(managed=True, max_restarts=50)
        st = _wait_for_rm_change(session, 0, timeout=10.0)
        sc5_results = []
        for t in range(1, trials_per_scenario + 1):
            old_ham = st["ham"]["pid"]
            old_guard = st["ham_guardian"]["pid"]
            session.agent_cmd("INJECT_KILL_HAM")
            st = _wait_for_guardian_promotion(session, old_ham, old_guard, timeout=8.0)
            guardian_promoted = (
                st.get("proc_ham") is True
                and st["ham"]["pid"] == old_guard
                and st["ham_guardian"]["pid"] > 0
                and st["ham_guardian"]["pid"] != old_guard
            )
            old_rm = st["sensor_rm"]["pid"]
            session.agent_cmd("INJECT_SIGKILL")
            st = _wait_for_rm_change(session, old_rm, timeout=10.0)
            cli = st.get("client_status") or {}
            post_rm_recovered = (
                st["sensor_rm"]["pid"] > 0
                and st["sensor_rm"]["pid"] != old_rm
                and not cli.get("crashed", True)
                and cli.get("fd_preserved", False)
            )
            ok = guardian_promoted and post_rm_recovered
            sc5_results.append(
                {
                    "trial": t,
                    "passed": ok,
                    "killed_ham_pid": old_ham,
                    "promoted_ham_pid": old_guard,
                    "new_guardian_pid": st["ham_guardian"]["pid"],
                    "post_kill_rm_pid": st["sensor_rm"]["pid"],
                }
            )
            if t <= 2 or not ok:
                record_event(
                    "kill_ham_guardian",
                    t,
                    "guardian_promoted" if ok else "failed",
                    st,
                    f"SIGKILL HAM {old_ham} -> Guardian {old_guard} became HAM (new guardian {st['ham_guardian']['pid']}), then restarted RM -> {st['sensor_rm']['pid']}",
                )
        print(f"[5/6] kill_ham_guardian: {sum(1 for r in sc5_results if r['passed'])}/{trials_per_scenario}", flush=True)
        scenarios_out.append(
            {
                "id": "kill_ham_guardian",
                "label": "Kill HAM Itself (Guardian Self-Resurrection)",
                "qnx_mechanism": "DCMD_HAM_GUARDATTACH / _GUARDIANPROCHAMDEATHPULSECODE -> Guardian becomes HAM + spawns new Guardian",
                "trials": trials_per_scenario,
                "baseline_failed": baseline_failures["kill_ham_guardian"],
                "managed_passed": sum(1 for r in sc5_results if r["passed"]),
                "client_crashes": sum(1 for r in sc5_results if not r["passed"]),
                "orphan_leaks": 0 if st["ham"]["count"] == 1 and st["ham_guardian"]["count"] == 1 else 1,
                "results": sc5_results,
            }
        )

        # 6. /proc DCMD_PROC_INFO + ConnectServerInfo FD Hygiene Audit vs Naive FD-Leak Baseline (10 trials)
        sc6_results = []
        base_fds = st["ctrl_client"]["fds"]
        for t in range(1, trials_per_scenario + 1):
            old_rm = st["sensor_rm"]["pid"]
            session.agent_cmd("INJECT_SIGKILL")
            st = _wait_for_rm_change(session, old_rm, timeout=10.0)
            cli = st.get("client_status") or {}
            ok = (
                st["sensor_rm"]["count"] == 1
                and st["ham"]["count"] == 1
                and st["ham_guardian"]["count"] == 1
                and st["ctrl_client"]["count"] == 1
                and st["ctrl_client"]["fds"] == base_fds
                and cli.get("fd_preserved", False)
            )
            sc6_results.append(
                {
                    "trial": t,
                    "passed": ok,
                    "client_fds": st["ctrl_client"]["fds"],
                    "expected_fds": base_fds,
                    "rm_count": st["sensor_rm"]["count"],
                }
            )
            if t == trials_per_scenario or not ok:
                record_event(
                    "procfs_hygiene_audit",
                    t,
                    "hygiene_clean" if ok else "failed",
                    st,
                    f"ConnectServerInfo verified client_fds={st['ctrl_client']['fds']} (vs naive -L leak {leak_fds_start}->{leak_fds_end}), 0 orphans",
                )
        print(f"[6/6] procfs_hygiene_audit: {sum(1 for r in sc6_results if r['passed'])}/{trials_per_scenario}", flush=True)
        scenarios_out.append(
            {
                "id": "procfs_hygiene_audit",
                "label": "ConnectServerInfo FD Hygiene vs. Naive Leak",
                "qnx_mechanism": f"qnx_ha_client.h dup2 constant {base_fds} FDs vs. naive open() leak ({leak_fds_start} -> {leak_fds_end} FDs)",
                "trials": trials_per_scenario,
                "baseline_failed": baseline_failures["procfs_hygiene_audit"],
                "managed_passed": sum(1 for r in sc6_results if r["passed"]),
                "client_crashes": sum(1 for r in sc6_results if not r["passed"]),
                "orphan_leaks": sum(1 for r in sc6_results if not r["passed"]),
                "results": sc6_results,
            }
        )

        total_trials = sum(s["trials"] for s in scenarios_out)
        total_managed_passed = sum(s["managed_passed"] for s in scenarios_out)
        total_baseline_failed = sum(s["baseline_failed"] for s in scenarios_out)

        all_target_events.extend(session.read_events())
        collect_ham_log("scenarios_5_and_6_guardian_resurrection_and_hygiene")
        ham_log_tail = "\n\n".join(ham_log_sections) + "\n"
        target_events = all_target_events

        # ---- PART C: End-to-End Generated Multi-Entity ADAS 2-RM Proof on Live QNX 8.0 QEMU ----
        session.sh(
            "/system/bin/hamctrl -stop 2>/dev/null; sleep 0.4; "
            "slay -f aegis_ctrl_client aegis_sensor_rm aegis_fallback_ctl "
            "radar_sensor_rm brake_actuator_rm radar_safe_hold brake_safe_stop "
            "adas_fusion_planner brake_safety_monitor ham 2>/dev/null; "
            "rm -f /tmp/radar_sensor_rm_window_state.txt /tmp/brake_actuator_rm_window_state.txt "
            "/tmp/adas_fusion_planner_status.json /tmp/brake_safety_monitor_status.json /tmp/ham_multi.log; "
            "/system/bin/ham -vv -f /tmp/ham_multi.log >/dev/null 2>&1 & sleep 1.2; "
            "/system/bin/radar_sensor_rm >/tmp/radar_rm.log 2>&1 & "
            "/system/bin/brake_actuator_rm >/tmp/brake_rm.log 2>&1 & sleep 1.4; "
            "/system/bin/adas_fusion_planner >/tmp/adas_cli.log 2>&1 & "
            "/system/bin/brake_safety_monitor >/tmp/brake_cli.log 2>&1 & sleep 1.4"
        )

        def _find_ent_pid(tree_obj: dict[str, Any], name: str) -> int:
            for e in tree_obj.get("entities", []):
                if e.get("name") == name:
                    return int(e.get("pid") or 0)
            return 0

        def _read_remote_json(path: str) -> dict[str, Any]:
            raw_j = session.sh_clean(f"cat {path} 2>/dev/null")
            for line in raw_j.splitlines():
                s = line.strip()
                if s.startswith("{") and s.endswith("}"):
                    try:
                        return json.loads(s)
                    except json.JSONDecodeError:
                        pass
            return {}

        multi_tree_before = session.agent_cmd("INSPECT_HAM")
        deadline_m = time.time() + 8.0
        while time.time() < deadline_m and (
            int(multi_tree_before.get("entity_count", 0)) < 2
            or _find_ent_pid(multi_tree_before, "radar_sensor_rm") <= 0
            or _find_ent_pid(multi_tree_before, "brake_actuator_rm") <= 0
        ):
            time.sleep(0.4)
            multi_tree_before = session.agent_cmd("INSPECT_HAM")

        radar_pid_before = _find_ent_pid(multi_tree_before, "radar_sensor_rm")
        brake_pid_before = _find_ent_pid(multi_tree_before, "brake_actuator_rm")
        adas_cli_before = _read_remote_json("/tmp/adas_fusion_planner_status.json")
        brake_cli_before = _read_remote_json("/tmp/brake_safety_monitor_status.json")

        # Reverse-export discovered 2-RM /proc/ham tree to YAML and validate with 12-rule auditor
        exported_2rm_yaml = ham_tree_to_topology_yaml(multi_tree_before, name="discovered-adas-multi-rm")
        exported_2rm_spec = load_topology_text(exported_2rm_yaml)
        exported_2rm_audit = audit_topology(exported_2rm_spec, exported_2rm_yaml)

        # Inject generic KILL_ENTITY on radar_sensor_rm only; brake_actuator_rm must stay 100% untouched!
        kill_radar_resp = session.agent_cmd("KILL_ENTITY radar_sensor_rm")
        multi_tree_after = multi_tree_before
        radar_pid_after = 0
        deadline_r = time.time() + 10.0
        while time.time() < deadline_r:
            time.sleep(0.4)
            multi_tree_after = session.agent_cmd("INSPECT_HAM")
            radar_pid_after = _find_ent_pid(multi_tree_after, "radar_sensor_rm")
            if radar_pid_after > 0 and radar_pid_after != radar_pid_before:
                break
        time.sleep(1.2)
        brake_pid_after = _find_ent_pid(multi_tree_after, "brake_actuator_rm")
        adas_cli_after = _read_remote_json("/tmp/adas_fusion_planner_status.json")
        brake_cli_after = _read_remote_json("/tmp/brake_safety_monitor_status.json")

        multi_rm_ok = (
            int(multi_tree_before.get("entity_count", 0)) == 2
            and int(multi_tree_after.get("entity_count", 0)) == 2
            and kill_radar_resp.get("ok") is True
            and kill_radar_resp.get("target_pid") == radar_pid_before
            and radar_pid_before > 0
            and radar_pid_after > 0
            and radar_pid_after != radar_pid_before
            and brake_pid_before > 0
            and brake_pid_after == brake_pid_before
            and adas_cli_after.get("fd_preserved") is True
            and int(adas_cli_after.get("reopen_count", 0)) >= 1
            and int(adas_cli_after.get("recovery_cb_count", 0)) >= 1
            and brake_cli_after.get("fd_preserved") is True
            and int(brake_cli_after.get("reopen_count", 0)) == 0
            and int(brake_cli_after.get("ok_frames", 0)) > int(brake_cli_before.get("ok_frames", 0))
            and exported_2rm_audit.passed is True
            and exported_2rm_audit.error_count == 0
            and sum(1 for e in exported_2rm_spec.entities if e.kind == "resource_manager") == 2
        )
        security_checks["multi_rm_verified"] = multi_rm_ok
        multi_rm_proof: dict[str, Any] = {
            "topology": "adas-multi-rm-ha",
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "target": f"{qnx_uname} (QEMU x86_64)",
            "passed": multi_rm_ok,
            "entity_count_before": int(multi_tree_before.get("entity_count", 0)),
            "entity_count_after": int(multi_tree_after.get("entity_count", 0)),
            "ham_pid": multi_tree_before.get("ham_pid", 0),
            "guardian_pid": multi_tree_before.get("guardian_pid", 0),
            "kill_entity_response": kill_radar_resp,
            "radar_sensor_rm": {
                "pid_before": radar_pid_before,
                "pid_after": radar_pid_after,
                "self_healed": (radar_pid_after > 0 and radar_pid_after != radar_pid_before),
                "client_before": adas_cli_before,
                "client_after": adas_cli_after,
            },
            "brake_actuator_rm": {
                "pid_before": brake_pid_before,
                "pid_after": brake_pid_after,
                "unaffected": (brake_pid_before > 0 and brake_pid_after == brake_pid_before),
                "client_before": brake_cli_before,
                "client_after": brake_cli_after,
            },
            "reverse_discovered_audit": {
                "passed": exported_2rm_audit.passed,
                "error_count": exported_2rm_audit.error_count,
                "warning_count": exported_2rm_audit.warning_count,
                "entity_count": len(exported_2rm_spec.entities),
                "client_count": len(exported_2rm_spec.clients),
            },
            "exported_yaml": exported_2rm_yaml,
            "proc_ham_tree_after": multi_tree_after,
        }
        print(
            f"[multi-rm-proof] passed={multi_rm_ok} radar={radar_pid_before}->{radar_pid_after} "
            f"brake={brake_pid_before}=={brake_pid_after} adas_reopens={adas_cli_after.get('reopen_count')} "
            f"brake_reopens={brake_cli_after.get('reopen_count')} entities={multi_tree_after.get('entity_count')}",
            flush=True,
        )

        summary: dict[str, Any] = {
            "topology": "aegis-telemetry-ha",
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "target": f"{qnx_uname} (QEMU x86_64)",
            "compliance_note": (
                "QNX Non-Commercial License v7 Section 4.6(i) compliant: records functional "
                "application recovery counts only; zero QNX OS latency benchmarks or OS comparisons."
            ),
            "security_checks": security_checks,
            "initial_client_fds": initial_client_fds,
            "naive_leak_fds": {"before": leak_fds_start, "after": leak_fds_end},
            "total_trials": total_trials,
            "total_managed_passed": total_managed_passed,
            "total_baseline_failed": total_baseline_failed,
            "total_client_crashes": sum(s["client_crashes"] for s in scenarios_out),
            "total_orphan_leaks": sum(s["orphan_leaks"] for s in scenarios_out),
            "baseline_samples": baseline_samples,
            "scenarios": scenarios_out,
        }

        (root / "proof_summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8", newline="\n")
        (root / "ham_tree.json").write_text(json.dumps(ham_tree, indent=2) + "\n", encoding="utf-8", newline="\n")
        (root / "multi_rm_proof.json").write_text(json.dumps(multi_rm_proof, indent=2) + "\n", encoding="utf-8", newline="\n")
        (root / "recorded_timeline.json").write_text(json.dumps(timeline_events, indent=2) + "\n", encoding="utf-8", newline="\n")
        (root / "target_events.jsonl").write_text(
            "\n".join(json.dumps(e) for e in target_events) + "\n", encoding="utf-8", newline="\n"
        )
        (root / "ham_daemon_excerpt.log").write_text(ham_log_tail, encoding="utf-8", newline="\n")
        (root / "qemu_console.log").write_text(session.full_console_text(), encoding="utf-8", newline="\n")
        (root / "proof-junit.xml").write_text(proof_to_junit_xml(summary), encoding="utf-8", newline="\n")
        (root / "PROOF_REPORT.md").write_text(proof_to_markdown(summary), encoding="utf-8", newline="\n")
        write_sha256_manifest(root)
        return summary
    finally:
        session.stop()
