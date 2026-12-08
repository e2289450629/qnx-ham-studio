/*
 * QNX-HAM Studio — QNX OS 8.0 Thread-Safe FD-Preserving HA Client Library
 *
 * QNX SDP 8.0 ships the native High Availability Manager (ham + libham) via
 * com.qnx.qnx800.target.os_services.ham, while legacy QNX 7.1 libha (ha_open /
 * ha_attach / ha_reopen) is not included. This Apache-2.0 header-only library
 * bridges that gap for QNX OS 8.0 with:
 *   - FD-preserving dup2() transparent reopen (zero descriptor drift, zero leaks)
 *   - Thread-safe mutex locking across concurrent worker threads
 *   - ha_attach()-style post-recovery callback hook (honors non-zero failure!)
 *   - POSIX nanosleep() backoff (safe for >= 1000 ms and strict -std=c11 builds)
 *   - Full recovery-aware wrappers: devctl(), read(), write(), and QNX MsgSend()
 *
 * Copyright 2026 Xuliu Tang (Apache-2.0)
 */
#ifndef QNX_HA_CLIENT_H
#define QNX_HA_CLIENT_H

#if defined(__QNX__)
#  if !defined(_QNX_SOURCE) && !defined(_POSIX_C_SOURCE)
#    define _QNX_SOURCE
#  endif
#else
#  if !defined(_POSIX_C_SOURCE)
#    define _POSIX_C_SOURCE 200809L
#  endif
#endif

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#ifdef __QNX__
#include <devctl.h>
#include <sys/neutrino.h>
#endif

/*
 * Post-recovery callback invoked immediately after open()+dup2() restores the
 * descriptor slot (while the connection mutex is held), allowing callers to
 * re-apply device configuration, calibration, or pulse subscriptions before
 * the failed I/O operation is transparently retried.
 * Return 0 on success, or non-zero to fail the recovery attempt and retry.
 */
typedef int (*qnx_ha_recovery_fn_t)(int fd, void *user_ctx);

typedef struct qnx_ha_conn {
    int                  fd;
    int                  oflag;
    int                  enable_recovery;
    int                  max_retries;
    int                  backoff_ms;
    int                  lock_initialized;
    int                  recovery_pending;
    uint32_t             reopen_count;
    uint32_t             fail_count;
    uint32_t             recovery_cb_count;
    qnx_ha_recovery_fn_t recovery_cb;
    void                *recovery_ctx;
    pthread_mutex_t      lock;
    char                 path[256];
} qnx_ha_conn_t;

/* Portable millisecond sleep using POSIX nanosleep() (safe for >= 1000 ms and strict C11). */
static inline void qnx_ha_sleep_ms(int ms) {
    if (ms <= 0) {
        return;
    }
    struct timespec req;
    req.tv_sec = (time_t)(ms / 1000);
    req.tv_nsec = (long)(ms % 1000) * 1000000L;
    while (nanosleep(&req, &req) == -1 && errno == EINTR) {
        /* resume remaining sleep */
    }
}

static inline int qnx_ha_reopen_oflags(int oflag) {
    /* Never pass creation/truncation flags on transparent reconnects */
    int masked = oflag;
#ifdef O_CREAT
    masked &= ~O_CREAT;
#endif
#ifdef O_EXCL
    masked &= ~O_EXCL;
#endif
#ifdef O_TRUNC
    masked &= ~O_TRUNC;
#endif
    return masked;
}

static inline int qnx_ha_is_recoverable_errno(int err) {
    /*
     * On QNX OS 8.0, when a Resource Manager dies mid-MsgSend or tears down its
     * channel during HAM restart/escalation, devctl()/read()/write()/MsgSend()
     * return one of these server/channel failure codes. Non-channel programming
     * or permission errors (EINVAL, ENOTTY, EACCES, EPERM, EFAULT, ENOMEM) are
     * never masked as retries.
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
#ifdef EHOSTDOWN
        case EHOSTDOWN:
#endif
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
    conn->fd = -1;
    if (snprintf(conn->path, sizeof(conn->path), "%s", path) >= (int)sizeof(conn->path)) {
        errno = ENAMETOOLONG;
        return -1;
    }
    int mrc = pthread_mutex_init(&conn->lock, NULL);
    if (mrc != 0) {
        errno = mrc;
        return -1;
    }
    conn->lock_initialized = 1;
    conn->oflag = qnx_ha_reopen_oflags(oflag);
    conn->enable_recovery = enable_recovery;
    conn->max_retries = (max_retries > 0 && max_retries <= 100) ? max_retries : 1;
    conn->backoff_ms = (backoff_ms >= 10 && backoff_ms <= 10000) ? backoff_ms : 200;

    int fd = open(path, conn->oflag);
    if (fd < 0 && enable_recovery) {
        for (int i = 0; i < conn->max_retries && fd < 0; ++i) {
            qnx_ha_sleep_ms(conn->backoff_ms);
            fd = open(path, conn->oflag);
        }
    }
    conn->fd = fd;
    if (fd < 0) {
        int saved_err = errno;
        pthread_mutex_destroy(&conn->lock);
        conn->lock_initialized = 0;
        errno = saved_err;
    }
    return fd;
}

static inline int qnx_ha_get_fd(qnx_ha_conn_t *conn) {
    if (conn == NULL || !conn->lock_initialized) {
        return -1;
    }
    pthread_mutex_lock(&conn->lock);
    int fd = conn->fd;
    pthread_mutex_unlock(&conn->lock);
    return fd;
}

static inline int qnx_ha_set_recovery_cb(
    qnx_ha_conn_t *conn,
    qnx_ha_recovery_fn_t cb,
    void *user_ctx
) {
    if (conn == NULL || !conn->lock_initialized) {
        errno = EINVAL;
        return -1;
    }
    pthread_mutex_lock(&conn->lock);
    conn->recovery_cb = cb;
    conn->recovery_ctx = user_ctx;
    pthread_mutex_unlock(&conn->lock);
    return 0;
}

/* Internal unlocked FD-preserving reopen; caller must hold conn->lock. */
static inline int qnx_ha_reopen_locked(qnx_ha_conn_t *conn) {
    if (conn == NULL || conn->fd < 0) {
        errno = EBADF;
        return -1;
    }
    int orig_fd = conn->fd;
    int last_err = EIO;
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
#ifdef O_CLOEXEC
                if ((conn->oflag & O_CLOEXEC) != 0) {
                    (void)fcntl(orig_fd, F_SETFD, FD_CLOEXEC);
                }
#endif
            }
            conn->fd = orig_fd;
            conn->reopen_count++;
            if (conn->recovery_cb != NULL) {
                conn->recovery_pending = 1;
                errno = 0;
                if (conn->recovery_cb(conn->fd, conn->recovery_ctx) != 0) {
                    last_err = (errno != 0) ? errno : EIO;
                    if (attempt < conn->max_retries) {
                        qnx_ha_sleep_ms(conn->backoff_ms);
                    }
                    continue;
                }
                conn->recovery_pending = 0;
                conn->recovery_cb_count++;
            } else {
                conn->recovery_pending = 0;
            }
            return attempt;
        }
        last_err = errno;
        if (attempt < conn->max_retries) {
            qnx_ha_sleep_ms(conn->backoff_ms);
        }
    }
    errno = last_err;
    return -1;
}

/*
 * Enforce the post-recovery calibration contract before issuing business I/O:
 * if a prior reopen succeeded on dup2() but recovery_cb() failed, block normal
 * I/O until recovery_cb() completes cleanly on the preserved descriptor.
 * If the preserved descriptor itself died again while recovery was pending
 * (recoverable errno such as EBADF/ESRCH/EPIPE), trigger open()+dup2() reopen
 * so the connection cannot wedge permanently.
 */
static inline int qnx_ha_ensure_recovered_locked(qnx_ha_conn_t *conn, int *recovered_out) {
    if (!conn->recovery_pending) {
        return 0;
    }
    if (conn->recovery_cb == NULL) {
        conn->recovery_pending = 0;
        return 0;
    }
    errno = 0;
    if (conn->recovery_cb(conn->fd, conn->recovery_ctx) == 0) {
        conn->recovery_pending = 0;
        conn->recovery_cb_count++;
        if (recovered_out != NULL && *recovered_out == 0) {
            *recovered_out = 1;
        }
        return 0;
    }
    int cb_err = (errno != 0) ? errno : EIO;
    if (conn->enable_recovery && qnx_ha_is_recoverable_errno(cb_err)) {
        int attempts = qnx_ha_reopen_locked(conn);
        if (attempts >= 0) {
            if (recovered_out != NULL && *recovered_out == 0) {
                *recovered_out = attempts;
            }
            return 0;
        }
        if (errno != 0) {
            cb_err = errno;
        }
    }
    errno = cb_err;
    return -1;
}

/*
 * Thread-safe FD-preserving transparent reopen (mirrors legacy ha_reopen()):
 * opens a fresh connection to the restarted QNX Resource Manager and dup2()'s
 * it onto the exact original descriptor slot so callers observe zero FD drift.
 */
static inline int qnx_ha_reopen(qnx_ha_conn_t *conn) {
    if (conn == NULL || !conn->lock_initialized) {
        errno = EBADF;
        return -1;
    }
    pthread_mutex_lock(&conn->lock);
    int rc = qnx_ha_reopen_locked(conn);
    pthread_mutex_unlock(&conn->lock);
    return rc;
}

static inline ssize_t qnx_ha_read(
    qnx_ha_conn_t *conn,
    void *buf,
    size_t nbytes,
    int *recovered_out
) {
    if (recovered_out != NULL) {
        *recovered_out = 0;
    }
    if (nbytes == 0) {
        return 0;
    }
    if (buf == NULL) {
        errno = EINVAL;
        return -1;
    }
    if (conn == NULL || !conn->lock_initialized) {
        errno = EBADF;
        return -1;
    }
    pthread_mutex_lock(&conn->lock);
    if (conn->fd < 0) {
        pthread_mutex_unlock(&conn->lock);
        errno = EBADF;
        return -1;
    }
    if (qnx_ha_ensure_recovered_locked(conn, recovered_out) != 0) {
        int rec_err = errno;
        conn->fail_count++;
        pthread_mutex_unlock(&conn->lock);
        errno = rec_err;
        return -1;
    }
    ssize_t n = read(conn->fd, buf, nbytes);
    if (n > 0) {
        pthread_mutex_unlock(&conn->lock);
        return n;
    }
    if (n == 0 && !conn->enable_recovery) {
        pthread_mutex_unlock(&conn->lock);
        return 0;
    }
    int err = (n == 0) ? EPIPE : errno;
    if (!conn->enable_recovery || !qnx_ha_is_recoverable_errno(err)) {
        conn->fail_count++;
        pthread_mutex_unlock(&conn->lock);
        errno = err;
        return -1;
    }
    int total_attempts = (recovered_out != NULL) ? *recovered_out : 0;
    for (int round = 0; round < 2; ++round) {
        int attempts = qnx_ha_reopen_locked(conn);
        if (attempts < 0) {
            err = errno;
            break;
        }
        total_attempts += attempts;
        n = read(conn->fd, buf, nbytes);
        if (n > 0) {
            if (recovered_out != NULL) {
                *recovered_out = total_attempts;
            }
            pthread_mutex_unlock(&conn->lock);
            return n;
        }
        err = (n == 0) ? EPIPE : errno;
        if (!qnx_ha_is_recoverable_errno(err)) {
            break;
        }
        if (round == 0) {
            qnx_ha_sleep_ms(conn->backoff_ms);
        }
    }
    if (recovered_out != NULL) {
        *recovered_out = total_attempts;
    }
    conn->fail_count++;
    pthread_mutex_unlock(&conn->lock);
    errno = err;
    return -1;
}

static inline ssize_t qnx_ha_write(
    qnx_ha_conn_t *conn,
    const void *buf,
    size_t nbytes,
    int *recovered_out
) {
    if (recovered_out != NULL) {
        *recovered_out = 0;
    }
    if (nbytes == 0) {
        return 0;
    }
    if (buf == NULL) {
        errno = EINVAL;
        return -1;
    }
    if (conn == NULL || !conn->lock_initialized) {
        errno = EBADF;
        return -1;
    }
    pthread_mutex_lock(&conn->lock);
    if (conn->fd < 0) {
        pthread_mutex_unlock(&conn->lock);
        errno = EBADF;
        return -1;
    }
    if (qnx_ha_ensure_recovered_locked(conn, recovered_out) != 0) {
        int rec_err = errno;
        conn->fail_count++;
        pthread_mutex_unlock(&conn->lock);
        errno = rec_err;
        return -1;
    }
    ssize_t n = write(conn->fd, buf, nbytes);
    if (n >= 0) {
        pthread_mutex_unlock(&conn->lock);
        return n;
    }
    int err = errno;
    if (!conn->enable_recovery || !qnx_ha_is_recoverable_errno(err)) {
        conn->fail_count++;
        pthread_mutex_unlock(&conn->lock);
        errno = err;
        return -1;
    }
    int total_attempts = (recovered_out != NULL) ? *recovered_out : 0;
    for (int round = 0; round < 2; ++round) {
        int attempts = qnx_ha_reopen_locked(conn);
        if (attempts < 0) {
            err = errno;
            break;
        }
        total_attempts += attempts;
        n = write(conn->fd, buf, nbytes);
        if (n >= 0) {
            if (recovered_out != NULL) {
                *recovered_out = total_attempts;
            }
            pthread_mutex_unlock(&conn->lock);
            return n;
        }
        err = errno;
        if (!qnx_ha_is_recoverable_errno(err)) {
            break;
        }
        if (round == 0) {
            qnx_ha_sleep_ms(conn->backoff_ms);
        }
    }
    if (recovered_out != NULL) {
        *recovered_out = total_attempts;
    }
    conn->fail_count++;
    pthread_mutex_unlock(&conn->lock);
    errno = err;
    return -1;
}

#ifdef __QNX__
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
    if (conn == NULL || !conn->lock_initialized) {
        return EBADF;
    }
    pthread_mutex_lock(&conn->lock);
    if (conn->fd < 0) {
        pthread_mutex_unlock(&conn->lock);
        return EBADF;
    }
    if (qnx_ha_ensure_recovered_locked(conn, recovered_out) != 0) {
        int rec_err = errno;
        conn->fail_count++;
        pthread_mutex_unlock(&conn->lock);
        return rec_err;
    }
    int rc = devctl(conn->fd, dcmd, data_ptr, n_bytes, dev_info_ptr);
    if (rc == EOK) {
        pthread_mutex_unlock(&conn->lock);
        return EOK;
    }
    if (!conn->enable_recovery || !qnx_ha_is_recoverable_errno(rc)) {
        conn->fail_count++;
        pthread_mutex_unlock(&conn->lock);
        return rc;
    }

    int total_attempts = (recovered_out != NULL) ? *recovered_out : 0;
    for (int round = 0; round < 2; ++round) {
        int attempts = qnx_ha_reopen_locked(conn);
        if (attempts < 0) {
            if (errno != 0) {
                rc = errno;
            }
            break;
        }
        total_attempts += attempts;
        rc = devctl(conn->fd, dcmd, data_ptr, n_bytes, dev_info_ptr);
        if (rc == EOK) {
            if (recovered_out != NULL) {
                *recovered_out = total_attempts;
            }
            pthread_mutex_unlock(&conn->lock);
            return EOK;
        }
        if (!qnx_ha_is_recoverable_errno(rc)) {
            break;
        }
        if (round == 0) {
            qnx_ha_sleep_ms(conn->backoff_ms);
        }
    }
    if (recovered_out != NULL) {
        *recovered_out = total_attempts;
    }
    conn->fail_count++;
    pthread_mutex_unlock(&conn->lock);
    return rc;
}

static inline long qnx_ha_msgsend(
    qnx_ha_conn_t *conn,
    const void *smsg,
    size_t sbytes,
    void *rmsg,
    size_t rbytes,
    int *recovered_out
) {
    if (recovered_out != NULL) {
        *recovered_out = 0;
    }
    if (conn == NULL || !conn->lock_initialized) {
        errno = EBADF;
        return -1;
    }
    pthread_mutex_lock(&conn->lock);
    if (conn->fd < 0) {
        pthread_mutex_unlock(&conn->lock);
        errno = EBADF;
        return -1;
    }
    if (qnx_ha_ensure_recovered_locked(conn, recovered_out) != 0) {
        int rec_err = errno;
        conn->fail_count++;
        pthread_mutex_unlock(&conn->lock);
        errno = rec_err;
        return -1;
    }
    errno = 0;
    long rc = MsgSend(conn->fd, smsg, sbytes, rmsg, rbytes);
    if (rc != -1) {
        pthread_mutex_unlock(&conn->lock);
        return rc;
    }
    int err = (errno != 0) ? errno : EIO;
    if (!conn->enable_recovery || !qnx_ha_is_recoverable_errno(err)) {
        conn->fail_count++;
        pthread_mutex_unlock(&conn->lock);
        errno = err;
        return -1;
    }
    int total_attempts = (recovered_out != NULL) ? *recovered_out : 0;
    for (int round = 0; round < 2; ++round) {
        int attempts = qnx_ha_reopen_locked(conn);
        if (attempts < 0) {
            err = errno;
            break;
        }
        total_attempts += attempts;
        errno = 0;
        rc = MsgSend(conn->fd, smsg, sbytes, rmsg, rbytes);
        if (rc != -1) {
            if (recovered_out != NULL) {
                *recovered_out = total_attempts;
            }
            pthread_mutex_unlock(&conn->lock);
            return rc;
        }
        err = (errno != 0) ? errno : EIO;
        if (!qnx_ha_is_recoverable_errno(err)) {
            break;
        }
        if (round == 0) {
            qnx_ha_sleep_ms(conn->backoff_ms);
        }
    }
    if (recovered_out != NULL) {
        *recovered_out = total_attempts;
    }
    conn->fail_count++;
    pthread_mutex_unlock(&conn->lock);
    errno = err;
    return -1;
}
#endif /* __QNX__ */

static inline void qnx_ha_close(qnx_ha_conn_t *conn) {
    if (conn == NULL) {
        return;
    }
    if (conn->lock_initialized) {
        pthread_mutex_lock(&conn->lock);
        if (conn->fd >= 0) {
            close(conn->fd);
            conn->fd = -1;
        }
        pthread_mutex_unlock(&conn->lock);
        pthread_mutex_destroy(&conn->lock);
        conn->lock_initialized = 0;
    } else if (conn->fd >= 0) {
        close(conn->fd);
        conn->fd = -1;
    }
}

#endif /* QNX_HA_CLIENT_H */
