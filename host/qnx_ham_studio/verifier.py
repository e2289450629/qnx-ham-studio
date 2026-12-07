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

from .ham_inspector import ham_tree_to_topology_yaml
from .qemu_bridge import QemuConfig, QnxQemuSession
from .reports import proof_to_junit_xml, proof_to_markdown, write_sha256_manifest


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

        # ---- PART A: Real Unguarded & FD-Leak Contrast Baselines (60 individual live trials) ----
        baseline_failures: dict[str, int] = {}
        baseline_samples: list[dict[str, Any]] = []
        session.bootstrap_stack(managed=False)

        for sc_id in (
            "sigkill_resmgr",
            "sigsegv_resmgr",
            "heartbeat_deadlock",
            "crash_loop_escalation",
            "kill_ham_guardian",
        ):
            fail_count = 0
            last_st: dict[str, Any] = {}
            for _t in range(1, trials_per_scenario + 1):
                st_b0 = session.reset_unguarded_pair()
                if sc_id in ("sigkill_resmgr", "crash_loop_escalation", "kill_ham_guardian"):
                    session.agent_cmd("INJECT_SIGKILL")
                    time.sleep(0.8)
                    st_b1 = session.agent_cmd("STATUS")
                    failed = (st_b1["sensor_rm"]["pid"] == 0) and (
                        st_b1["ctrl_client"]["count"] == 0
                        or (st_b1.get("client_status") or {}).get("crashed", False)
                    )
                elif sc_id == "sigsegv_resmgr":
                    session.agent_cmd("INJECT_SIGSEGV")
                    time.sleep(0.8)
                    st_b1 = session.agent_cmd("STATUS")
                    failed = (st_b1["sensor_rm"]["pid"] == 0) and (
                        st_b1["ctrl_client"]["count"] == 0
                        or (st_b1.get("client_status") or {}).get("crashed", False)
                    )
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
                f"[baseline] {sc_id}: unguarded_failed={fail_count}/{trials_per_scenario} "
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
        security_checks["recovery_cb_gain_synced"] = (
            cli_after_3.get("recovery_cb_count", 0) >= trials_per_scenario * 3
            and (st.get("frame") or {}).get("config_gain") == 250
        )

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
