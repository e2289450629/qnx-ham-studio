/*
 * Intentionally Flawed QNX 8.0 LiDAR Resource Manager & Client Example
 *
 * Used to demonstrate `qnx-ham scan examples/flawed_lidar_driver.c`:
 * catches 6 real QNX OS 8.0 migration & High Availability anti-patterns
 * BEFORE compiling or deploying to a target board:
 *   - QNXC008: legacy QNX 7.1 <ha/ha.h> / ha_open() absent in QNX SDP 8.0
 *   - QNXC001: sub-HAMHBEATMIN (250 ms < 1000 ms) heartbeat interval
 *   - QNXC003: inverted heartbeat thresholds (low_missed=3 >= high_missed=2)
 *   - QNXC002: synchronous ham_attach_self() before dispatch_block() deadlock
 *   - QNXC005: CONDHBEATMISSEDHIGH without ham_action_notify_signal(SIGKILL)
 *   - QNXC006: ham_action_restart() missing ham_action_fail_execute()
 */
#include <ha/ham.h>
#include <ha/ha.h>
#include <fcntl.h>
#include <sys/dispatch.h>
#include <sys/iofunc.h>

int main(void) {
    dispatch_t *dpp = dispatch_create();
    resmgr_attr_t rattr = {0};
    resmgr_connect_funcs_t cfuncs;
    resmgr_io_funcs_t ifuncs;
    iofunc_attr_t attr;
    iofunc_func_init(_RESMGR_CONNECT_NFUNCS, &cfuncs, _RESMGR_IO_NFUNCS, &ifuncs);
    resmgr_attach(dpp, &rattr, "/dev/adas/lidar0", _FTYPE_ANY, 0, &cfuncs, &ifuncs, &attr);

    /* BUG 1 (QNXC001): 250 ms violates QNX 8.0 HAMHBEATMIN (1000 ms) */
    /* BUG 2 (QNXC003): hpdl=3 >= hpdh=2 */
    /* BUG 3 (QNXC002): synchronous ham_attach_self() before dispatch_block() deadlocks waitfor() */
    ham_connect(0);
    ham_entity_t *ehdl = ham_attach_self("lidar_rm", 250 * 1000000ULL, 3, 2, 0);

    ham_condition_t *c_death = ham_condition(ehdl, CONDDEATH, "on_death", 0);
    /* BUG 4 (QNXC006): missing ham_action_fail_execute() failsafe */
    ham_action_restart(c_death, "restart_lidar", "/system/bin/lidar_rm", 0);
    ham_action_waitfor(c_death, "wait_lidar", "/dev/adas/lidar0", 5000, 0);

    /* BUG 5 (QNXC005): CONDHBEATMISSEDHIGH without SIGKILL cannot clear a frozen process */
    ham_condition_t *c_hb = ham_condition(ehdl, CONDHBEATMISSEDHIGH, "on_hb_high", 0);
    ham_action_log(c_hb, "log_only", "LiDAR missed heartbeat", 1, 1, 0);

    /* BUG 6 (QNXC008): Legacy QNX 7.1 libha call does not link on QNX SDP 8.0 */
    int fd = ha_open("/dev/adas/imu0", O_RDONLY);
    (void)fd;

    dispatch_context_t *ctp = dispatch_context_alloc(dpp);
    while (1) {
        ctp = dispatch_block(ctp);
        dispatch_handler(ctp);
    }
    return 0;
}
