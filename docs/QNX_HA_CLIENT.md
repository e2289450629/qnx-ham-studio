# Migrating from QNX 7.1 `libha` to QNX OS 8.0 `qnx_ha_client.h`

QNX SDP 8.0 ships the native **High Availability Manager (`ham`, `hamctrl`, `libham.so.2`, `<ha/ham.h>`)** via the QNX Software Center package `com.qnx.qnx800.target.os_services.ham`. However, legacy QNX 7.1 **`libha`** (`<ha/ha.h>`, `ha_open()`, `ha_attach()`, `ha_reopen()`, `ha_close()`) is **not included** in QNX SDP 8.0.

**[`target/include/qnx_ha_client.h`](../target/include/qnx_ha_client.h)** is a standalone, single-header, **Apache-2.0** C11 drop-in bridge built specifically for QNX OS 8.0 clients communicating with HAM-managed Resource Managers.

> **Compliance Notice (QNX Non-Commercial License v7 Section 4.6(i)):** This guide documents functional API behavior, FD-slot preservation, and unit/integration correctness only. No OS performance benchmarks or cross-OS comparisons are included.

---

## 1. Key Capabilities

- **Zero-drift FD-preserving `dup2()` reopen**: Reopens the restarted QNX Resource Manager mount path (e.g. `/dev/aegis/telemetry`) and atomically `dup2()`s the new descriptor onto the exact original descriptor slot (`orig_fd == cur_fd`, zero FD leaks verified via `ConnectServerInfo()`).
- **Thread-safe connection locking**: Protects reopen, recovery callback execution, and I/O retries with an internal `pthread_mutex_t` per `qnx_ha_conn_t`.
- **`ha_attach()`-style post-recovery hook**: Register a callback via `qnx_ha_set_recovery_cb()` that runs immediately after `open() + dup2()` succeeds (while holding the connection mutex) to re-apply device configuration (`devctl`), calibration parameters, or HAM pulse subscriptions before retrying the interrupted I/O call.
- **Full QNX 8.0 & POSIX I/O wrapper suite**: `qnx_ha_devctl()`, `qnx_ha_msgsend()`, `qnx_ha_read()`, `qnx_ha_write()`, plus explicit `qnx_ha_reopen()`.
- **Strict `errno` classification**: Retries only server/channel teardown failures (`EBADF`, `ESRCH`, `EPIPE`, `EIO`, `ENOENT`, `ENXIO`, `ESTALE`, `ECONNRESET`, `ECONNABORTED`, `ENOTCONN`, `EINTR`, `EAGAIN`, `ENOSYS`, `EHOSTDOWN`, `ETIMEDOUT`, `ECANCELED`). Programming or permission errors (`EINVAL`, `ENOTTY`, `EACCES`, `EPERM`, `EFAULT`, `ENOMEM`) are returned immediately without masking bugs.

---

## 2. QNX 7.1 `libha` -> QNX 8.0 `qnx_ha_client.h` API Mapping

| Legacy QNX 7.1 `libha` (`<ha/ha.h>`) | QNX 8.0 `qnx_ha_client.h` (Apache-2.0) | Notes |
|---|---|---|
| `#include <ha/ha.h>` + `-lha` | `#include "qnx_ha_client.h"` (header-only) | No extra target shared library required in IFS (`libha.so` is absent in QNX 8.0) |
| `ha_open(path, oflag, rfn, rhdl, flags)` | `qnx_ha_open(&conn, path, oflag, enable_recovery, max_retries, backoff_ms)` | Bounded retry loop during startup; validates absolute paths |
| `ha_attach(fd, rfn, rhdl, flags)` | `qnx_ha_set_recovery_cb(&conn, cb, user_ctx)` | Callback signature: `int (*qnx_ha_recovery_fn_t)(int fd, void *user_ctx)` |
| `ha_reopen(fd, path, oflag, ...)` | `qnx_ha_reopen(&conn)` | Opens fresh descriptor and `dup2(fresh, orig_fd)` + closes `fresh` |
| `devctl(fd, ...)` + manual `ha_reopen` | `qnx_ha_devctl(&conn, dcmd, data, nbytes, &info, &recovered)` | Auto-reopens, fires recovery callback, and retries `devctl()` seamlessly |
| `MsgSend(coid, ...)` + manual recovery | `qnx_ha_msgsend(&conn, smsg, sbytes, rmsg, rbytes, &recovered)` | QNX microkernel `MsgSend()` wrapper (`#ifdef __QNX__`) |
| `read()` / `write()` + manual recovery | `qnx_ha_read()` / `qnx_ha_write()` | Portable across QNX 8.0 and POSIX/Linux CI host unit tests |
| `ha_close(fd)` | `qnx_ha_close(&conn)` | Closes FD and destroys internal `pthread_mutex_t` |

---

## 3. Before & After Migration Example

### Legacy QNX 7.1 (`libha` — fails to compile/link on QNX SDP 8.0)

```c
#include <ha/ha.h>
#include <devctl.h>

int my_recover(int old_fd, void *hdl) {
    return ha_reopen(old_fd, "/dev/aegis/telemetry", O_RDONLY, 0);
}

int fd = ha_open("/dev/aegis/telemetry", O_RDONLY, my_recover, NULL, 0);
```

### QNX OS 8.0 (`qnx_ha_client.h` + HAM Microkernel Pulse Wakeup)

```c
#include <fcntl.h>
#include <devctl.h>
#include "qnx_ha_client.h"

static int on_rm_recovered(int fd, void *ctx) {
    uint32_t gain = *(uint32_t *)ctx;
    /* Re-apply stateful calibration immediately after dup2() restores the FD slot */
    int rc = devctl(fd, DCMD_AEGIS_SET_CONFIG, &gain, sizeof(gain), NULL);
    return (rc == EOK || rc == ENOTTY) ? 0 : -1;
}

int main(void) {
    qnx_ha_conn_t conn;
    uint32_t desired_gain = 250U;

    if (qnx_ha_open(&conn, "/dev/aegis/telemetry", O_RDONLY, 1, 16, 250) < 0) {
        return 1;
    }
    qnx_ha_set_recovery_cb(&conn, on_rm_recovered, &desired_gain);
    on_rm_recovered(conn.fd, &desired_gain);

    /* Transparently recovers across SIGKILL, SIGSEGV, deadlock kill, and SAFE_FALLBACK */
    aegis_telemetry_frame_t frame;
    int recovered_attempts = 0;
    int rc = qnx_ha_devctl(&conn, DCMD_AEGIS_GET_FRAME, &frame, sizeof(frame), NULL, &recovered_attempts);
    /* conn.fd remains identical to orig_fd before and after HAM restart! */

    qnx_ha_close(&conn);
    return rc == EOK ? 0 : 1;
}
```

### Pairing with Event-Driven HAM Pulses (`ham_action_notify_pulse`)

For immediate reconnect wakeups instead of fixed polling delays, pair `qnx_ha_client.h` with a public QNX microkernel channel (`ChannelCreate(0)` — never `_NTO_CHF_PRIVATE`, which blocks HAM delivery!) and `pthread_cond_timedwait(CLOCK_MONOTONIC)`:

1. Receiver thread blocks in `MsgReceivePulse(chid, &pulse, sizeof(pulse), NULL)`.
2. When HAM delivers `AEGIS_PULSE_RM_DEATH` or `AEGIS_PULSE_ESCALATED`, the receiver thread sets a pending flag and calls `pthread_cond_signal(&wake_cond)`.
3. Main thread wakes immediately out of `pthread_cond_timedwait()` and invokes `qnx_ha_devctl()`, which executes `qnx_ha_reopen()` + `on_rm_recovered()` without waiting for the remainder of `poll_ms`.

See the complete production implementation in [`target/src/aegis_ctrl_client.c`](../target/src/aegis_ctrl_client.c).

---

## 4. Running the Standalone Unit Test Suite

`target/tests/test_qnx_ha_client.c` verifies errno classification, path validation, FD-preserving `dup2()` reopen, post-recovery callback execution, and multi-threaded concurrent `qnx_ha_reopen()` safety on **both** QNX OS 8.0 and standard POSIX/Linux CI hosts:

### On a Linux CI Host (Zero QNX SDP Required)

```bash
gcc -std=c11 -Wall -Wextra -Werror -O2 -pthread -Itarget/include target/tests/test_qnx_ha_client.c -o /tmp/test_qnx_ha_client
/tmp/test_qnx_ha_client
# Output: {"test":"test_qnx_ha_client","passed":true,"reopens":24,"recovery_cbs":21,"orig_fd":3}
# (21 successful recovery callbacks + 3 forced-callback-failure retry checks verifying uncalibrated I/O is blocked)
```

### Cross-Compiling for QNX OS 8.0 (`x86_64` or `aarch64le`)

```bash
source ~/qnx800/qnxsdp-env.sh
qcc -Vgcc_ntox86_64 -Wall -Wextra -O2 -Itarget/include -o test_qnx_ha_client target/tests/test_qnx_ha_client.c
# Or for Raspberry Pi 4/5 / ARM64:
qcc -Vgcc_ntoaarch64le -Wall -Wextra -O2 -Itarget/include -o test_qnx_ha_client target/tests/test_qnx_ha_client.c
```

---

## 5. Catching Legacy `libha` & Migration Bugs Automatically

Run `qnx-ham scan` across any QNX C/C++ codebase to detect legacy `<ha/ha.h>` / `ha_open()` (`QNXC008`), sub-`HAMHBEATMIN` intervals (`QNXC001`), `_IO_STAT`/`EEXIST` deadlocks (`QNXC002`), dangling `_RESMGR_PTR` stack replies (`QNXC009`), premature `PROCMGR_AID_SPAWN` drops (`QNXC010`), Linux `/proc/<pid>/fd` paths (`QNXC011`), and private pulse channels (`QNXC012`):

```bash
qnx-ham scan path/to/your/qnx_drivers --sarif qnx-scan.sarif --junit qnx-scan.xml
```
