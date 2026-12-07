/*
 * QNX-HAM Studio — Recovery-Aware HA Control Client (QNX OS 8.0)
 *
 * Polls /dev/aegis/telemetry via native QNX devctl() (MsgSend). Supports:
 *   - Managed mode (default): FD-preserving qnx_ha_reopen() (dup2) so client
 *     never crashes when HAM restarts or escalates the Resource Manager.
 *   - Unguarded mode (-U): plain POSIX FD with zero recovery (exits on first
 *     stale server error) for reproducible side-by-side proof testing.
 *
 * Copyright 2026 Xuliu Tang (Apache-2.0)
 */
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/neutrino.h>
#include <time.h>
#include <unistd.h>

#include "aegis_proto.h"
#include "qnx_ha_client.h"

static volatile sig_atomic_t g_running = 1;

static void handle_sig(int sig) {
    (void)sig;
    g_running = 0;
}

static int parse_int_range(const char *s, int min_v, int max_v, int fallback) {
    if (s == NULL || *s == '\0') {
        return fallback;
    }
    char *end = NULL;
    errno = 0;
    long v = strtol(s, &end, 10);
    if (errno != 0 || end == s || *end != '\0' || v < min_v || v > max_v) {
        return fallback;
    }
    return (int)v;
}

static void write_status(
    const char *status_path,
    int orig_fd,
    int cur_fd,
    uint32_t ok_frames,
    uint32_t reopens,
    uint32_t failures,
    const aegis_telemetry_frame_t *last_frame,
    int crashed
) {
    char tmp_path[300];
    int n = snprintf(tmp_path, sizeof(tmp_path), "%s.%d.tmp", status_path, (int)getpid());
    if (n < 0 || n >= (int)sizeof(tmp_path)) {
        return;
    }
    int fd = open(tmp_path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) {
        return;
    }
    FILE *fp = fdopen(fd, "w");
    if (fp == NULL) {
        close(fd);
        unlink(tmp_path);
        return;
    }
    fprintf(
        fp,
        "{\"client_pid\":%d,\"orig_fd\":%d,\"cur_fd\":%d,\"fd_preserved\":%s,"
        "\"ok_frames\":%u,\"reopen_count\":%u,\"fail_count\":%u,\"crashed\":%s,"
        "\"last_server_pid\":%d,\"last_gen\":%u,\"last_mode\":\"%s\",\"last_seq\":%u}\n",
        (int)getpid(),
        orig_fd,
        cur_fd,
        (orig_fd >= 0 && orig_fd == cur_fd) ? "true" : "false",
        (unsigned)ok_frames,
        (unsigned)reopens,
        (unsigned)failures,
        crashed ? "true" : "false",
        last_frame ? (int)last_frame->server_pid : 0,
        last_frame ? (unsigned)last_frame->generation : 0U,
        (last_frame && last_frame->mode == AEGIS_MODE_SAFE_FALLBACK) ? "SAFE_FALLBACK" : "PRIMARY",
        last_frame ? (unsigned)last_frame->seq : 0U
    );
    fclose(fp);
    rename(tmp_path, status_path);
}

int main(int argc, char **argv) {
    char mount_path[256] = AEGIS_DEFAULT_MOUNT;
    char status_path[256] = "/tmp/aegis_client_status.json";
    int enable_recovery = 1;
    int retries = 16;
    int backoff_ms = 250;
    int poll_ms = 200;
    int max_iters = 0; /* 0 = run until SIGTERM */

    int opt;
    while ((opt = getopt(argc, argv, "p:s:r:b:t:n:U")) != -1) {
        switch (opt) {
            case 'p':
                snprintf(mount_path, sizeof(mount_path), "%s", optarg);
                break;
            case 's':
                snprintf(status_path, sizeof(status_path), "%s", optarg);
                break;
            case 'r':
                retries = parse_int_range(optarg, 1, 100, 16);
                break;
            case 'b':
                backoff_ms = parse_int_range(optarg, 10, 10000, 250);
                break;
            case 't':
                poll_ms = parse_int_range(optarg, 20, 10000, 200);
                break;
            case 'n':
                max_iters = parse_int_range(optarg, 0, INT_MAX, 0);
                break;
            case 'U':
                enable_recovery = 0;
                break;
            default:
                break;
        }
    }

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = handle_sig;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGINT, &sa, NULL);

    qnx_ha_conn_t conn;
    int fd = qnx_ha_open(&conn, mount_path, O_RDONLY, enable_recovery, retries, backoff_ms);
    if (fd < 0) {
        write_status(status_path, -1, -1, 0, 0, 1, NULL, 1);
        fprintf(stderr, "aegis_ctrl_client: open %s failed: %s\n", mount_path, strerror(errno));
        return EXIT_FAILURE;
    }

    int orig_fd = fd;
    uint32_t ok_frames = 0;
    int32_t last_pid = 0;
    aegis_telemetry_frame_t frame;
    memset(&frame, 0, sizeof(frame));

    int iter = 0;
    while (g_running && (max_iters <= 0 || iter < max_iters)) {
        iter++;
        int recovered_attempts = 0;
        int dev_info = 0;
        int rc = qnx_ha_devctl(
            &conn,
            DCMD_AEGIS_GET_FRAME,
            &frame,
            sizeof(frame),
            &dev_info,
            &recovered_attempts
        );
        if (rc != EOK || frame.magic != AEGIS_FRAME_MAGIC) {
            write_status(status_path, orig_fd, conn.fd, ok_frames, conn.reopen_count, conn.fail_count, &frame, 1);
            fprintf(
                stdout,
                "{\"event\":\"client_fatal_io\",\"errno\":%d,\"reopens\":%u,\"ok_frames\":%u}\n",
                rc,
                (unsigned)conn.reopen_count,
                (unsigned)ok_frames
            );
            fflush(stdout);
            qnx_ha_close(&conn);
            return EXIT_FAILURE;
        }

        ok_frames++;
        if (recovered_attempts > 0 || (last_pid != 0 && frame.server_pid != last_pid)) {
            FILE *efp = fopen(AEGIS_EVENT_LOG, "a");
            if (efp != NULL) {
                struct timespec ts;
                clock_gettime(CLOCK_MONOTONIC, &ts);
                fprintf(
                    efp,
                    "{\"ts_s\":%ld,\"component\":\"aegis_ctrl_client\",\"pid\":%d,\"gen\":%u,"
                    "\"event\":\"client_reconnected\",\"detail\":\"old_srv=%d new_srv=%d fd=%d mode=%s attempts=%d\"}\n",
                    (long)ts.tv_sec,
                    (int)getpid(),
                    (unsigned)frame.generation,
                    (int)last_pid,
                    (int)frame.server_pid,
                    conn.fd,
                    frame.mode == AEGIS_MODE_SAFE_FALLBACK ? "SAFE_FALLBACK" : "PRIMARY",
                    recovered_attempts
                );
                fclose(efp);
            }
        }
        last_pid = frame.server_pid;
        write_status(status_path, orig_fd, conn.fd, ok_frames, conn.reopen_count, conn.fail_count, &frame, 0);
        usleep((useconds_t)((uint64_t)poll_ms * 1000ULL));
    }

    qnx_ha_close(&conn);
    return EXIT_SUCCESS;
}
