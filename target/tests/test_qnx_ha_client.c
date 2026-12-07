/*
 * QNX-HAM Studio — Standalone Unit Test Suite for qnx_ha_client.h
 *
 * Verifies:
 *   1. Recoverable vs non-recoverable errno classification
 *   2. Argument validation (relative paths, NULL pointers)
 *   3. FD-preserving dup2() reopen (orig_fd == cur_fd, zero drift)
 *   4. ha_attach()-style post-recovery callback execution
 *   5. Thread-safe concurrent qnx_ha_reopen() and qnx_ha_read()
 *
 * Copyright 2026 Xuliu Tang (Apache-2.0)
 */
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "qnx_ha_client.h"

static int g_cb_hits = 0;
static int g_cb_last_fd = -1;

static int test_recovery_cb(int fd, void *ctx) {
    int *expected_fd = (int *)ctx;
    g_cb_hits++;
    g_cb_last_fd = fd;
    if (expected_fd != NULL && fd != *expected_fd) {
        return -1;
    }
    return 0;
}

typedef struct worker_arg {
    qnx_ha_conn_t *conn;
    int orig_fd;
    int ok;
} worker_arg_t;

static void *concurrent_reopen_worker(void *arg) {
    worker_arg_t *w = (worker_arg_t *)arg;
    for (int i = 0; i < 10; ++i) {
        if (qnx_ha_reopen(w->conn) < 0 || w->conn->fd != w->orig_fd) {
            w->ok = 0;
            return NULL;
        }
    }
    w->ok = 1;
    return NULL;
}

int main(void) {
    /* 1. Errno classification */
    assert(qnx_ha_is_recoverable_errno(EBADF) == 1);
    assert(qnx_ha_is_recoverable_errno(ESRCH) == 1);
    assert(qnx_ha_is_recoverable_errno(ESTALE) == 1);
    assert(qnx_ha_is_recoverable_errno(EINVAL) == 0);
    assert(qnx_ha_is_recoverable_errno(EPERM) == 0);
    assert(qnx_ha_is_recoverable_errno(ENOTTY) == 0);

    /* 2. Input validation */
    qnx_ha_conn_t bad;
    assert(qnx_ha_open(&bad, "relative/path", O_RDONLY, 1, 2, 10) == -1);
    assert(errno == EINVAL);

    /* 3. Create temp file and verify FD-preserving dup2 + recovery callback */
    const char *tmp_file = "/tmp/qnx_ha_unit_test.dat";
    int wfd = open(tmp_file, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    assert(wfd >= 0);
    assert(write(wfd, "QNX8-HA-OK\n", 11) == 11);
    close(wfd);

    qnx_ha_conn_t conn;
    int orig_fd = qnx_ha_open(&conn, tmp_file, O_RDONLY, 1, 5, 10);
    assert(orig_fd >= 0);
    assert(qnx_ha_set_recovery_cb(&conn, test_recovery_cb, &orig_fd) == 0);

    /* Read first time */
    char buf[32];
    memset(buf, 0, sizeof(buf));
    int rec = 0;
    ssize_t n = qnx_ha_read(&conn, buf, sizeof(buf) - 1, &rec);
    assert(n == 11);
    assert(strcmp(buf, "QNX8-HA-OK\n") == 0);
    assert(rec == 0);

    /* Next read hits EOF (0) -> triggers qnx_ha_reopen_locked() + dup2 + recovery_cb + retry! */
    memset(buf, 0, sizeof(buf));
    n = qnx_ha_read(&conn, buf, sizeof(buf) - 1, &rec);
    assert(n == 11);
    assert(strcmp(buf, "QNX8-HA-OK\n") == 0);
    assert(rec >= 1);
    assert(conn.fd == orig_fd);
    assert(conn.reopen_count == 1U);
    assert(conn.recovery_cb_count == 1U);
    assert(g_cb_hits == 1 && g_cb_last_fd == orig_fd);

    /* 4. Thread-safe concurrent reopens keep FD slot invariant */
    pthread_t t1, t2;
    worker_arg_t a1 = {&conn, orig_fd, 0};
    worker_arg_t a2 = {&conn, orig_fd, 0};
    assert(pthread_create(&t1, NULL, concurrent_reopen_worker, &a1) == 0);
    assert(pthread_create(&t2, NULL, concurrent_reopen_worker, &a2) == 0);
    pthread_join(t1, NULL);
    pthread_join(t2, NULL);
    assert(a1.ok == 1 && a2.ok == 1);
    assert(conn.fd == orig_fd);
    assert(conn.reopen_count == 21U);
    assert(conn.recovery_cb_count == 21U);

    qnx_ha_close(&conn);
    unlink(tmp_file);
    printf("{\"test\":\"test_qnx_ha_client\",\"passed\":true,\"reopens\":%u,\"recovery_cbs\":%u,\"orig_fd\":%d}\n",
           (unsigned)conn.reopen_count,
           (unsigned)conn.recovery_cb_count,
           orig_fd);
    return 0;
}
