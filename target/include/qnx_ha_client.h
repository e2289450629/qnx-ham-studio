/*
 * QNX-HAM Studio — QNX OS 8.0 Transparent FD-Preserving HA Client Library
 *
 * QNX SDP 8.0 ships the native High Availability Manager (ham + libham) via
 * com.qnx.qnx800.target.os_services.ham, while legacy libha is not included.
 * This header provides a zero-dependency, Apache-2.0, FD-preserving recovery
 * wrapper (open + dup2 + bounded retry + stale server detection) for QNX 8.0.
 *
 * Copyright 2026 Xuliu Tang (Apache-2.0)
 */
#ifndef QNX_HA_CLIENT_H
#define QNX_HA_CLIENT_H

#include <devctl.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

typedef struct qnx_ha_conn {
    int      fd;
    int      oflag;
    int      enable_recovery;
    int      max_retries;
    int      backoff_ms;
    uint32_t reopen_count;
    uint32_t fail_count;
    char     path[256];
} qnx_ha_conn_t;

static inline int qnx_ha_is_recoverable_errno(int err) {
    /*
     * On QNX OS 8.0, when a Resource Manager dies mid-MsgSend or tears down its
     * channel during HAM restart/escalation, devctl() can return one of these
     * server/channel failure codes. Non-channel programming/permission errors
     * (EINVAL, ENOTTY, EACCES, EPERM, EFAULT, ENOMEM) are NOT masked as retries.
     */
    switch (err) {
        case EBADF:
        case ESRCH:
        case EPIPE:
        case EIO:
        case ENOENT:
        case ENXIO:
        case ESTALE:
        case ECONNRESET:
        case ECONNABORTED:
        case ENOTCONN:
        case EINTR:
        case EAGAIN:
        case ENOSYS:
        case EHOSTDOWN:
        case ETIMEDOUT:
        case ECANCELED:
            return 1;
        default:
            return 0;
    }
}

static inline int qnx_ha_open(
    qnx_ha_conn_t *conn,
    const char *path,
    int oflag,
    int enable_recovery,
    int max_retries,
    int backoff_ms
) {
    if (conn == NULL || path == NULL || path[0] != '/') {
        errno = EINVAL;
        return -1;
    }
    memset(conn, 0, sizeof(*conn));
    if (snprintf(conn->path, sizeof(conn->path), "%s", path) >= (int)sizeof(conn->path)) {
        errno = ENAMETOOLONG;
        return -1;
    }
    conn->oflag = oflag;
    conn->enable_recovery = enable_recovery;
    conn->max_retries = (max_retries > 0 && max_retries <= 100) ? max_retries : 1;
    conn->backoff_ms = (backoff_ms >= 10 && backoff_ms <= 10000) ? backoff_ms : 200;

    int fd = open(path, oflag);
    if (fd < 0 && enable_recovery) {
        for (int i = 0; i < conn->max_retries && fd < 0; ++i) {
            usleep((useconds_t)conn->backoff_ms * 1000U);
            fd = open(path, oflag);
        }
    }
    conn->fd = fd;
    return fd;
}

/*
 * FD-preserving transparent reopen (mirrors legacy ha_reopen() semantics):
 * opens a fresh connection to the restarted QNX Resource Manager and dup2()'s
 * it onto the exact original descriptor slot so callers see zero FD drift.
 */
static inline int qnx_ha_reopen(qnx_ha_conn_t *conn) {
    if (conn == NULL || conn->fd < 0) {
        errno = EBADF;
        return -1;
    }
    int orig_fd = conn->fd;
    for (int attempt = 1; attempt <= conn->max_retries; ++attempt) {
        int fresh = open(conn->path, conn->oflag);
        if (fresh >= 0) {
            if (fresh != orig_fd) {
                if (dup2(fresh, orig_fd) == -1) {
                    int saved = errno;
                    close(fresh);
                    errno = saved;
                    return -1;
                }
                close(fresh);
            }
            conn->fd = orig_fd;
            conn->reopen_count++;
            return attempt;
        }
        usleep((useconds_t)conn->backoff_ms * 1000U);
    }
    return -1;
}

static inline int qnx_ha_devctl(
    qnx_ha_conn_t *conn,
    int dcmd,
    void *data_ptr,
    size_t n_bytes,
    int *dev_info_ptr,
    int *recovered_out
) {
    if (recovered_out != NULL) {
        *recovered_out = 0;
    }
    if (conn == NULL || conn->fd < 0) {
        return EBADF;
    }
    int rc = devctl(conn->fd, dcmd, data_ptr, n_bytes, dev_info_ptr);
    if (rc == EOK) {
        return EOK;
    }
    if (!conn->enable_recovery || !qnx_ha_is_recoverable_errno(rc)) {
        conn->fail_count++;
        return rc;
    }

    int total_attempts = 0;
    for (int round = 0; round < 4; ++round) {
        int attempts = qnx_ha_reopen(conn);
        if (attempts < 0) {
            conn->fail_count++;
            return rc;
        }
        total_attempts += attempts;
        rc = devctl(conn->fd, dcmd, data_ptr, n_bytes, dev_info_ptr);
        if (rc == EOK) {
            if (recovered_out != NULL) {
                *recovered_out = total_attempts;
            }
            return EOK;
        }
        if (!qnx_ha_is_recoverable_errno(rc)) {
            break;
        }
        usleep((useconds_t)conn->backoff_ms * 1000U);
    }
    if (recovered_out != NULL) {
        *recovered_out = total_attempts;
    }
    conn->fail_count++;
    return rc;
}

static inline void qnx_ha_close(qnx_ha_conn_t *conn) {
    if (conn != NULL && conn->fd >= 0) {
        close(conn->fd);
        conn->fd = -1;
    }
}

#endif /* QNX_HA_CLIENT_H */
