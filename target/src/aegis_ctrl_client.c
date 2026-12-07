/*
 * QNX-HAM Studio — Recovery-Aware HA Control Client (QNX OS 8.0)
 *
 * Polls /dev/aegis/telemetry via native QNX devctl() (MsgSend) and receives
 * native microkernel Pulses from HAM (ChannelCreate + MsgReceivePulse +
 * ham_action_notify_pulse). Supports:
 *   - Managed mode (default): thread-safe FD-preserving qnx_ha_reopen() (dup2)
 *     + ha_attach()-style recovery callback re-syncing DCMD_AEGIS_SET_CONFIG
 *     and pulse subscription on every Resource Manager restart.
 *   - Unguarded mode (-U): plain POSIX FD with zero recovery (exits on first
 *     stale server error) for reproducible side-by-side proof testing.
 *   - Naive FD-leak baseline mode (-L): re-opens without close()/dup2() so
 *     ConnectServerInfo() proves real FD leakage vs qnx_ha_client.h.
 *
 * Copyright 2026 Xuliu Tang (Apache-2.0)
 */
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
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
static uint32_t g_pulse_rx_count = 0;
static uint32_t g_pulse_wakeup_count = 0;
static uint32_t g_state_pulse_count = 0;
static uint32_t g_raise_pulse_count = 0;
static int g_last_pulse_code = 0;
static int g_last_pulse_val = 0;
static int g_chid = -1;

static pthread_mutex_t g_wake_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t g_log_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t g_wake_cond;
static int g_wake_cond_ready = 0;
static int g_pulse_wakeup_pending = 0;

typedef struct client_recovery_ctx {
    uint32_t desired_gain;
    int      pulse_chid;
} client_recovery_ctx_t;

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

static const char *pulse_code_label(int code) {
    if (code == AEGIS_PULSE_RM_DEATH) {
        return "AEGIS_PULSE_RM_DEATH";
    }
    if (code == AEGIS_PULSE_HB_MISSED) {
        return "AEGIS_PULSE_HB_MISSED";
    }
    if (code == AEGIS_PULSE_ESCALATED) {
        return "AEGIS_PULSE_ESCALATED";
    }
    if (code == AEGIS_PULSE_STATE_DEGRADED) {
        return "AEGIS_PULSE_STATE_DEGRADED";
    }
    if (code == AEGIS_PULSE_FAULT_RAISED) {
        return "AEGIS_PULSE_FAULT_RAISED";
    }
    return "NONE";
}

static void fputs_json_escaped(FILE *fp, const char *s) {
    if (s == NULL) {
        return;
    }
    for (const unsigned char *p = (const unsigned char *)s; *p != '\0'; ++p) {
        if (*p == '"' || *p == '\\') {
            fputc('\\', fp);
            fputc((int)*p, fp);
        } else if (*p == '\n') {
            fputs("\\n", fp);
        } else if (*p == '\r') {
            fputs("\\r", fp);
        } else if (*p < 0x20U) {
            fprintf(fp, "\\u%04x", (unsigned)*p);
        } else {
            fputc((int)*p, fp);
        }
    }
}

static void log_client_event(const char *event, uint32_t gen, const char *detail) {
    pthread_mutex_lock(&g_log_mu);
    FILE *efp = fopen(AEGIS_EVENT_LOG, "a");
    if (efp != NULL) {
        struct timespec ts;
        clock_gettime(CLOCK_MONOTONIC, &ts);
        fprintf(
            efp,
            "{\"ts_s\":%ld,\"component\":\"aegis_ctrl_client\",\"pid\":%d,\"gen\":%u,\"event\":\"",
            (long)ts.tv_sec,
            (int)getpid(),
            (unsigned)gen
        );
        fputs_json_escaped(efp, event ? event : "");
        fputs("\",\"detail\":\"", efp);
        fputs_json_escaped(efp, detail ? detail : "");
        fputs("\"}\n", efp);
        fclose(efp);
    }
    pthread_mutex_unlock(&g_log_mu);
}

static void *pulse_receiver_thread(void *arg) {
    (void)arg;
    struct _pulse pulse;
    while (g_running && g_chid >= 0) {
        int rc = MsgReceivePulse(g_chid, &pulse, sizeof(pulse), NULL);
        if (rc == -1) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        pthread_mutex_lock(&g_wake_mu);
        g_pulse_rx_count++;
        g_last_pulse_code = (int)pulse.code;
        g_last_pulse_val = (int)pulse.value.sival_int;
        if (pulse.code == AEGIS_PULSE_STATE_DEGRADED) {
            g_state_pulse_count++;
        } else if (pulse.code == AEGIS_PULSE_FAULT_RAISED) {
            g_raise_pulse_count++;
        } else if (pulse.code == AEGIS_PULSE_RM_DEATH || pulse.code == AEGIS_PULSE_ESCALATED) {
            /* Event-driven wakeup: immediately nudge main loop out of timed wait to reconnect */
            g_pulse_wakeup_pending = 1;
            if (g_wake_cond_ready) {
                pthread_cond_signal(&g_wake_cond);
            }
        }
        uint32_t rx_snap = g_pulse_rx_count;
        uint32_t wake_snap = g_pulse_wakeup_count;
        pthread_mutex_unlock(&g_wake_mu);

        char detail[128];
        snprintf(
            detail,
            sizeof(detail),
            "code=%s(%d) val=%d rx_total=%u wakeups=%u",
            pulse_code_label((int)pulse.code),
            (int)pulse.code,
            (int)pulse.value.sival_int,
            (unsigned)rx_snap,
            (unsigned)wake_snap
        );
        log_client_event("ham_pulse_received", (uint32_t)pulse.value.sival_int, detail);
    }
    return NULL;
}

static int init_wakeup_cond(void) {
    pthread_condattr_t cattr;
    if (pthread_condattr_init(&cattr) != 0) {
        return -1;
    }
    if (pthread_condattr_setclock(&cattr, CLOCK_MONOTONIC) != 0) {
        pthread_condattr_destroy(&cattr);
        return -1;
    }
    int rc = pthread_cond_init(&g_wake_cond, &cattr);
    pthread_condattr_destroy(&cattr);
    if (rc == 0) {
        g_wake_cond_ready = 1;
    }
    return rc;
}

static void destroy_wakeup_cond(void) {
    if (g_wake_cond_ready) {
        pthread_cond_destroy(&g_wake_cond);
        g_wake_cond_ready = 0;
    }
}

/* Wait up to poll_ms on CLOCK_MONOTONIC (sliced <= 250ms for fast SIGTERM), or wake immediately on HAM pulse */
static int wait_poll_or_pulse(int poll_ms) {
    if (!g_wake_cond_ready) {
        qnx_ha_sleep_ms(poll_ms);
        return 0;
    }
    int remaining = poll_ms > 0 ? poll_ms : 10;
    while (g_running && remaining > 0) {
        int slice = remaining > 250 ? 250 : remaining;
        remaining -= slice;
        struct timespec ts;
        clock_gettime(CLOCK_MONOTONIC, &ts);
        uint64_t add_ns = (uint64_t)slice * 1000000ULL;
        ts.tv_sec += (time_t)(add_ns / 1000000000ULL);
        ts.tv_nsec += (long)(add_ns % 1000000000ULL);
        if (ts.tv_nsec >= 1000000000L) {
            ts.tv_sec += 1;
            ts.tv_nsec -= 1000000000L;
        }
        pthread_mutex_lock(&g_wake_mu);
        while (g_running && !g_pulse_wakeup_pending) {
            int rc = pthread_cond_timedwait(&g_wake_cond, &g_wake_mu, &ts);
            if (rc == ETIMEDOUT || rc != 0) {
                break;
            }
        }
        if (g_pulse_wakeup_pending) {
            g_pulse_wakeup_pending = 0;
            g_pulse_wakeup_count++;
            pthread_mutex_unlock(&g_wake_mu);
            return 1;
        }
        pthread_mutex_unlock(&g_wake_mu);
    }
    return 0;
}

/*
 * ha_attach()-style post-recovery callback:
 * Re-applies device configuration (DCMD_AEGIS_SET_CONFIG) and HAM pulse
 * subscription (DCMD_AEGIS_SUBSCRIBE_PULSE) immediately after dup2() reopen.
 * Safely tolerates ENOTTY when failing over to SAFE_FALLBACK.
 */
static int on_ha_recover(int fd, void *user_ctx) {
    client_recovery_ctx_t *ctx = (client_recovery_ctx_t *)user_ctx;
    if (ctx == NULL || fd < 0) {
        return -1;
    }
    uint32_t gain = ctx->desired_gain;
    int rc_cfg = devctl(fd, DCMD_AEGIS_SET_CONFIG, &gain, sizeof(gain), NULL);
    if (rc_cfg != EOK && rc_cfg != ENOTTY) {
        return -1;
    }
    if (ctx->pulse_chid >= 0) {
        aegis_pulse_sub_t sub;
        sub.pid = (int32_t)getpid();
        sub.chid = (int32_t)ctx->pulse_chid;
        int rc_sub = devctl(fd, DCMD_AEGIS_SUBSCRIBE_PULSE, &sub, sizeof(sub), NULL);
        if (rc_sub != EOK && rc_sub != ENOTTY) {
            return -1;
        }
    }
    return 0;
}

static void write_status(
    const char *status_path,
    int orig_fd,
    int cur_fd,
    uint32_t ok_frames,
    uint32_t reopens,
    uint32_t failures,
    uint32_t recovery_cbs,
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
    pthread_mutex_lock(&g_wake_mu);
    uint32_t rx_snap = g_pulse_rx_count;
    uint32_t wake_snap = g_pulse_wakeup_count;
    uint32_t state_snap = g_state_pulse_count;
    uint32_t raise_snap = g_raise_pulse_count;
    int code_snap = g_last_pulse_code;
    int val_snap = g_last_pulse_val;
    pthread_mutex_unlock(&g_wake_mu);

    fprintf(
        fp,
        "{\"client_pid\":%d,\"orig_fd\":%d,\"cur_fd\":%d,\"fd_preserved\":%s,"
        "\"ok_frames\":%u,\"reopen_count\":%u,\"fail_count\":%u,\"recovery_cb_count\":%u,"
        "\"pulse_chid\":%d,\"pulse_rx_count\":%u,\"pulse_wakeup_count\":%u,"
        "\"state_pulse_count\":%u,\"raise_pulse_count\":%u,"
        "\"last_pulse_code\":\"%s\",\"last_pulse_val\":%d,"
        "\"crashed\":%s,\"last_server_pid\":%d,\"last_gen\":%u,\"last_mode\":\"%s\","
        "\"last_seq\":%u,\"last_config_gain\":%u}\n",
        (int)getpid(),
        orig_fd,
        cur_fd,
        (orig_fd >= 0 && orig_fd == cur_fd) ? "true" : "false",
        (unsigned)ok_frames,
        (unsigned)reopens,
        (unsigned)failures,
        (unsigned)recovery_cbs,
        g_chid,
        (unsigned)rx_snap,
        (unsigned)wake_snap,
        (unsigned)state_snap,
        (unsigned)raise_snap,
        pulse_code_label(code_snap),
        val_snap,
        crashed ? "true" : "false",
        last_frame ? (int)last_frame->server_pid : 0,
        last_frame ? (unsigned)last_frame->generation : 0U,
        (last_frame && last_frame->mode == AEGIS_MODE_SAFE_FALLBACK) ? "SAFE_FALLBACK" : "PRIMARY",
        last_frame ? (unsigned)last_frame->seq : 0U,
        last_frame ? (unsigned)last_frame->config_gain : 0U
    );
    if (fclose(fp) == 0) {
        rename(tmp_path, status_path);
    } else {
        unlink(tmp_path);
    }
}

int main(int argc, char **argv) {
    char mount_path[256] = AEGIS_DEFAULT_MOUNT;
    char status_path[256] = "/tmp/aegis_client_status.json";
    int enable_recovery = 1;
    int leak_baseline_mode = 0; /* -L: naive open() without close/dup2 to prove FD leak detection */
    int retries = 16;
    int backoff_ms = 250;
    int poll_ms = 200;
    int max_iters = 0; /* 0 = run until SIGTERM */
    uint32_t desired_gain = 250U;

    int opt;
    while ((opt = getopt(argc, argv, "p:s:r:b:t:n:g:UL")) != -1) {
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
            case 'g':
                desired_gain = (uint32_t)parse_int_range(optarg, 1, 10000, 250);
                break;
            case 'U':
                enable_recovery = 0;
                break;
            case 'L':
                leak_baseline_mode = 1;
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

    /* Initialize CLOCK_MONOTONIC condvar and public microkernel Channel for HAM Pulses */
    pthread_t pulse_tid = 0;
    int pulse_started = 0;
    if (enable_recovery) {
        (void)init_wakeup_cond();
        g_chid = ChannelCreate(0);
        if (g_chid >= 0 && pthread_create(&pulse_tid, NULL, pulse_receiver_thread, NULL) == 0) {
            pulse_started = 1;
        }
    }

    qnx_ha_conn_t conn;
    int fd = qnx_ha_open(&conn, mount_path, O_RDONLY, enable_recovery, retries, backoff_ms);
    if (fd < 0) {
        write_status(status_path, -1, -1, 0, 0, 1, 0, NULL, 1);
        fprintf(stderr, "aegis_ctrl_client: open %s failed: %s\n", mount_path, strerror(errno));
        if (g_chid >= 0) {
            g_running = 0;
            ChannelDestroy(g_chid);
            if (pulse_started) {
                pthread_join(pulse_tid, NULL);
            }
        }
        destroy_wakeup_cond();
        return EXIT_FAILURE;
    }

    client_recovery_ctx_t rec_ctx;
    rec_ctx.desired_gain = desired_gain;
    rec_ctx.pulse_chid = g_chid;
    if (enable_recovery) {
        qnx_ha_set_recovery_cb(&conn, on_ha_recover, &rec_ctx);
        /* Apply initial device config + pulse subscription on first connect */
        (void)on_ha_recover(conn.fd, &rec_ctx);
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

        /* Naive FD-leak baseline (-L): deliberately open() new FD without closing old FD or dup2() */
        if (leak_baseline_mode && rc != EOK && qnx_ha_is_recoverable_errno(rc)) {
            for (int a = 1; a <= retries; ++a) {
                int leaked_fd = open(mount_path, O_RDONLY);
                if (leaked_fd >= 0) {
                    conn.fd = leaked_fd;
                    conn.reopen_count++;
                    rc = devctl(conn.fd, DCMD_AEGIS_GET_FRAME, &frame, sizeof(frame), &dev_info);
                    if (rc == EOK) {
                        recovered_attempts = a;
                        break;
                    }
                }
                qnx_ha_sleep_ms(backoff_ms);
            }
        }

        if (rc != EOK || frame.magic != AEGIS_FRAME_MAGIC) {
            write_status(
                status_path,
                orig_fd,
                conn.fd,
                ok_frames,
                conn.reopen_count,
                conn.fail_count,
                conn.recovery_cb_count,
                &frame,
                1
            );
            fprintf(
                stdout,
                "{\"event\":\"client_fatal_io\",\"errno\":%d,\"reopens\":%u,\"ok_frames\":%u}\n",
                rc,
                (unsigned)conn.reopen_count,
                (unsigned)ok_frames
            );
            fflush(stdout);
            qnx_ha_close(&conn);
            if (g_chid >= 0) {
                g_running = 0;
                ChannelDestroy(g_chid);
                if (pulse_started) {
                    pthread_join(pulse_tid, NULL);
                }
            }
            destroy_wakeup_cond();
            return EXIT_FAILURE;
        }

        ok_frames++;
        if (recovered_attempts > 0 || (last_pid != 0 && frame.server_pid != last_pid)) {
            char detail[160];
            pthread_mutex_lock(&g_wake_mu);
            uint32_t rx_snap = g_pulse_rx_count;
            uint32_t wake_snap = g_pulse_wakeup_count;
            pthread_mutex_unlock(&g_wake_mu);
            snprintf(
                detail,
                sizeof(detail),
                "old_srv=%d new_srv=%d fd=%d mode=%s gain=%u attempts=%d pulses=%u wakeups=%u",
                (int)last_pid,
                (int)frame.server_pid,
                conn.fd,
                frame.mode == AEGIS_MODE_SAFE_FALLBACK ? "SAFE_FALLBACK" : "PRIMARY",
                (unsigned)frame.config_gain,
                recovered_attempts,
                (unsigned)rx_snap,
                (unsigned)wake_snap
            );
            log_client_event("client_reconnected", frame.generation, detail);
        }
        last_pid = frame.server_pid;
        write_status(
            status_path,
            orig_fd,
            conn.fd,
            ok_frames,
            conn.reopen_count,
            conn.fail_count,
            conn.recovery_cb_count,
            &frame,
            0
        );
        (void)wait_poll_or_pulse(poll_ms);
    }

    qnx_ha_close(&conn);
    if (g_chid >= 0) {
        ChannelDestroy(g_chid);
        if (pulse_started) {
            pthread_join(pulse_tid, NULL);
        }
    }
    destroy_wakeup_cond();
    return EXIT_SUCCESS;
}
