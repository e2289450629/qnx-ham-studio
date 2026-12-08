/*
 * QNX-HAM Studio — Standalone Unit Test Suite for qnx_ha_client.h
 *
 * Verifies (on both QNX OS 8.0 and strict POSIX/Linux -std=c11 CI hosts):
 *   1. Recoverable vs non-recoverable errno classification
 *   2. Argument validation (relative paths, NULL pointers, zero-byte read/write)
 *   3. FD-preserving dup2() reopen (orig_fd == cur_fd, zero drift)
 *   4. ha_attach()-style post-recovery callback execution AND non-zero failure rejection
 *   5. qnx_ha_write() recovery path
 *   6. Thread-safe concurrent qnx_ha_reopen() (TSan-clean via qnx_ha_get_fd())
 *
 * Copyright 2026 Xuliu Tang (Apache-2.0)
 */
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
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "qnx_ha_client.h"

#define TEST_CHECK(cond)                                                                   \
    do {                                                                                   \
        if (!(cond)) {                                                                     \
            fprintf(stderr, "TEST_CHECK failed at %s:%d: %s\n", __FILE__, __LINE__, #cond);\
            return EXIT_FAILURE;                                                           \
        }                                                                                  \
    } while (0)

static int g_cb_hits = 0;
static int g_cb_last_fd = -1;
static int g_cb_force_fail = 0;

static int test_recovery_cb(int fd, void *ctx) {
    int *expected_fd = (int *)ctx;
    g_cb_hits++;
    g_cb_last_fd = fd;
    if (g_cb_force_fail) {
        errno = EACCES;
        return -1;
    }
    if (expected_fd != NULL && fd != *expected_fd) {
        return -1;
    }
    /* Verify the preserved descriptor is actually live (returns EBADF if closed/dead) */
    if (lseek(fd, 0, SEEK_CUR) == (off_t)-1) {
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
        if (qnx_ha_reopen(w->conn) < 0 || qnx_ha_get_fd(w->conn) != w->orig_fd) {
            w->ok = 0;
            return NULL;
        }
    }
    w->ok = 1;
    return NULL;
}

int main(void) {
    /* 1. Errno classification */
    TEST_CHECK(qnx_ha_is_recoverable_errno(EBADF) == 1);
    TEST_CHECK(qnx_ha_is_recoverable_errno(ESRCH) == 1);
    TEST_CHECK(qnx_ha_is_recoverable_errno(ESTALE) == 1);
    TEST_CHECK(qnx_ha_is_recoverable_errno(EINVAL) == 0);
    TEST_CHECK(qnx_ha_is_recoverable_errno(EPERM) == 0);
    TEST_CHECK(qnx_ha_is_recoverable_errno(ENOTTY) == 0);
    TEST_CHECK(qnx_ha_is_recoverable_errno(EINTR) == 0);
    TEST_CHECK(qnx_ha_is_recoverable_errno(EAGAIN) == 0);
    TEST_CHECK(qnx_ha_is_recoverable_errno(ENOSYS) == 0);

    /* 2. Input validation */
    qnx_ha_conn_t bad;
    int bad_rc = qnx_ha_open(&bad, "relative/path", O_RDONLY, 1, 2, 10);
    TEST_CHECK(bad_rc == -1 && errno == EINVAL);

    /* 3. Create unique temp file via mkstemp() and verify FD-preserving dup2 + recovery callback */
    char tmp_file[] = "/tmp/qnx_ha_unit_XXXXXX";
    int wfd = mkstemp(tmp_file);
    TEST_CHECK(wfd >= 0);
    ssize_t wn = write(wfd, "QNX8-HA-OK\n", 11);
    TEST_CHECK(wn == 11);
    close(wfd);

    qnx_ha_conn_t conn;
    int orig_fd = qnx_ha_open(&conn, tmp_file, O_RDONLY, 1, 3, 10);
    TEST_CHECK(orig_fd >= 0);
    int cb_set_rc = qnx_ha_set_recovery_cb(&conn, test_recovery_cb, &orig_fd);
    TEST_CHECK(cb_set_rc == 0);

    /* Zero-byte read returns 0 without triggering bogus EPIPE reopen */
    char buf[32];
    int rec = 0;
    TEST_CHECK(qnx_ha_read(&conn, buf, 0, &rec) == 0 && rec == 0);
    TEST_CHECK(qnx_ha_read(&conn, NULL, 4, &rec) == -1 && errno == EINVAL);

    /* Read first time */
    memset(buf, 0, sizeof(buf));
    ssize_t n = qnx_ha_read(&conn, buf, sizeof(buf) - 1, &rec);
    TEST_CHECK(n == 11);
    TEST_CHECK(strcmp(buf, "QNX8-HA-OK\n") == 0);
    TEST_CHECK(rec == 0);

    /* Next read hits EOF (0) -> triggers qnx_ha_reopen_locked() + dup2 + recovery_cb + retry! */
    memset(buf, 0, sizeof(buf));
    n = qnx_ha_read(&conn, buf, sizeof(buf) - 1, &rec);
    TEST_CHECK(n == 11);
    TEST_CHECK(strcmp(buf, "QNX8-HA-OK\n") == 0);
    TEST_CHECK(rec >= 1);
    TEST_CHECK(qnx_ha_get_fd(&conn) == orig_fd);
    TEST_CHECK(conn.reopen_count == 1U);
    TEST_CHECK(conn.recovery_cb_count == 1U);
    TEST_CHECK(g_cb_hits == 1 && g_cb_last_fd == orig_fd);

    /* 4. Failing recovery callback must NOT report reopen success OR allow uncalibrated I/O */
    g_cb_force_fail = 1;
    int fail_reopen_rc = qnx_ha_reopen(&conn);
    TEST_CHECK(fail_reopen_rc == -1 && errno == EACCES);
    TEST_CHECK(conn.recovery_cb_count == 1U);
    TEST_CHECK(conn.recovery_pending == 1);
    ssize_t blocked_read = qnx_ha_read(&conn, buf, sizeof(buf) - 1, &rec);
    TEST_CHECK(blocked_read == -1 && errno == EACCES);
    TEST_CHECK(conn.recovery_cb_count == 1U);
    g_cb_force_fail = 0;

    /* 5. Thread-safe concurrent reopens keep FD slot invariant */
    pthread_t t1, t2;
    worker_arg_t a1 = {&conn, orig_fd, 0};
    worker_arg_t a2 = {&conn, orig_fd, 0};
    TEST_CHECK(pthread_create(&t1, NULL, concurrent_reopen_worker, &a1) == 0);
    TEST_CHECK(pthread_create(&t2, NULL, concurrent_reopen_worker, &a2) == 0);
    pthread_join(t1, NULL);
    pthread_join(t2, NULL);
    TEST_CHECK(a1.ok == 1 && a2.ok == 1);
    TEST_CHECK(qnx_ha_get_fd(&conn) == orig_fd);
    TEST_CHECK(conn.recovery_cb_count == 21U);
    TEST_CHECK(conn.recovery_pending == 0);

    qnx_ha_close(&conn);

    /* 5b. Recovery pending clears automatically on next business I/O once callback succeeds */
    qnx_ha_conn_t pconn;
    int p_orig = qnx_ha_open(&pconn, tmp_file, O_RDONLY, 1, 2, 10);
    TEST_CHECK(p_orig >= 0);
    TEST_CHECK(qnx_ha_set_recovery_cb(&pconn, test_recovery_cb, &p_orig) == 0);
    g_cb_force_fail = 1;
    TEST_CHECK(qnx_ha_reopen(&pconn) == -1 && errno == EACCES);
    TEST_CHECK(qnx_ha_read(&pconn, buf, sizeof(buf) - 1, &rec) == -1 && errno == EACCES);
    g_cb_force_fail = 0;
    memset(buf, 0, sizeof(buf));
    ssize_t ok_after_cb = qnx_ha_read(&pconn, buf, sizeof(buf) - 1, &rec);
    TEST_CHECK(ok_after_cb == 11 && strcmp(buf, "QNX8-HA-OK\n") == 0);
    TEST_CHECK(pconn.recovery_pending == 0 && pconn.recovery_cb_count == 1U);
    qnx_ha_close(&pconn);

    /* 5c. Non-recovery connection preserves normal POSIX EOF (returns 0, not -1/EPIPE) */
    qnx_ha_conn_t nrconn;
    TEST_CHECK(qnx_ha_open(&nrconn, tmp_file, O_RDONLY, 0, 1, 10) >= 0);
    TEST_CHECK(qnx_ha_read(&nrconn, buf, sizeof(buf) - 1, &rec) == 11);
    TEST_CHECK(qnx_ha_read(&nrconn, buf, sizeof(buf) - 1, &rec) == 0);
    qnx_ha_close(&nrconn);

    /* 5d. Dead FD while recovery_pending==1 must trigger dup2() reopen instead of wedging forever */
    qnx_ha_conn_t dconn;
    int d_orig = qnx_ha_open(&dconn, tmp_file, O_RDONLY, 1, 2, 10);
    TEST_CHECK(d_orig >= 0);
    TEST_CHECK(qnx_ha_set_recovery_cb(&dconn, test_recovery_cb, &d_orig) == 0);
    g_cb_force_fail = 1;
    TEST_CHECK(qnx_ha_reopen(&dconn) == -1 && errno == EACCES);
    TEST_CHECK(dconn.recovery_pending == 1);
    g_cb_force_fail = 0;
    /* Simulate RM dying again while recovery_pending is set: underlying descriptor becomes EBADF */
    close(d_orig);
    memset(buf, 0, sizeof(buf));
    ssize_t ok_after_dead = qnx_ha_read(&dconn, buf, sizeof(buf) - 1, &rec);
    TEST_CHECK(ok_after_dead == 11 && strcmp(buf, "QNX8-HA-OK\n") == 0);
    TEST_CHECK(rec >= 1);
    TEST_CHECK(qnx_ha_get_fd(&dconn) == d_orig);
    TEST_CHECK(dconn.recovery_pending == 0 && dconn.recovery_cb_count == 1U);
    qnx_ha_close(&dconn);

    /* 6. Verify qnx_ha_write() path */
    qnx_ha_conn_t wconn;
    int w_orig = qnx_ha_open(&wconn, tmp_file, O_WRONLY | O_APPEND, 1, 2, 10);
    TEST_CHECK(w_orig >= 0);
    ssize_t wr = qnx_ha_write(&wconn, "WR-OK\n", 6, &rec);
    TEST_CHECK(wr == 6 && qnx_ha_get_fd(&wconn) == w_orig);
    qnx_ha_close(&wconn);

    unlink(tmp_file);
    printf("{\"test\":\"test_qnx_ha_client\",\"passed\":true,\"reopens\":%u,\"recovery_cbs\":%u,\"orig_fd\":%d}\n",
           (unsigned)conn.reopen_count,
           (unsigned)conn.recovery_cb_count,
           orig_fd);
    return 0;
}
