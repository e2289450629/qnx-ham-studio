/*
 * QNX-HAM Studio — Primary Self-Healing Telemetry Resource Manager (QNX OS 8.0)
 *
 * Demonstrates native QNX 8.0 microkernel + High Availability Manager APIs:
 *   - resmgr_attach(), dispatch_create(), iofunc_*(), MsgReply()
 *   - ConnectClientInfoExt(), procmgr_ability() least-privilege hardening
 *   - CLOCK_MONOTONIC sliding-window restart budget (-m max_restarts -w window_sec)
 *   - Stateful DCMD_AEGIS_SET_CONFIG + zero-trust DCMD_AEGIS_SUBSCRIBE_PULSE
 *   - ham_connect(), ham_attach_self(), ham_heartbeat(), ham_condition(),
 *     ham_condition_state(), ham_condition_raise(),
 *     ham_action_restart(), ham_action_execute(), ham_action_waitfor(),
 *     ham_action_notify_signal(), ham_action_notify_pulse(),
 *     ham_action_fail_execute(), ham_action_log(),
 *     ham_entity_condition_state(), ham_entity_condition_raise()
 *
 * Copyright 2026 Xuliu Tang (Apache-2.0)
 */
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <ha/ham.h>
#include <limits.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/dispatch.h>
#include <sys/iofunc.h>
#include <sys/neutrino.h>
#include <sys/procmgr.h>
#include <time.h>
#include <unistd.h>

#include "aegis_proto.h"

static _Atomic sig_atomic_t g_running = 1;
static _Atomic int g_freeze_hb = 0;
static _Atomic uint32_t g_seq = 0;
static _Atomic uint32_t g_hb_count = 0;
static _Atomic uint32_t g_config_gain = AEGIS_DEFAULT_CONFIG_GAIN;
static uint32_t g_generation = 1;
static _Atomic uint32_t g_window_starts = 1;
static int64_t g_window_ts[128];
static int g_window_ts_n = 0;
static _Atomic int g_armed_escalate = 0;
static int g_ham_connected = 0;

typedef struct aegis_ocb {
    iofunc_ocb_t hdr;
    char         read_buf[256];
    int          read_len;
} aegis_ocb_t;

static IOFUNC_OCB_T *aegis_ocb_calloc(resmgr_context_t *ctp, IOFUNC_ATTR_T *attr) {
    (void)ctp;
    (void)attr;
    return (IOFUNC_OCB_T *)calloc(1, sizeof(aegis_ocb_t));
}

static void aegis_ocb_free(IOFUNC_OCB_T *ocb) {
    free(ocb);
}
static ham_entity_t *g_ehdl = NULL;
static pthread_mutex_t g_log_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t g_ham_mu = PTHREAD_MUTEX_INITIALIZER;

static void sleep_ms(int ms) {
    if (ms <= 0) {
        return;
    }
    int remaining = ms;
    while (remaining > 0 && atomic_load(&g_running)) {
        int chunk = remaining > 100 ? 100 : remaining;
        struct timespec req;
        req.tv_sec = (time_t)(chunk / 1000);
        req.tv_nsec = (long)(chunk % 1000) * 1000000L;
        while (nanosleep(&req, &req) == -1 && errno == EINTR && atomic_load(&g_running)) {
            /* resume remaining sleep */
        }
        remaining -= chunk;
    }
}

static void free_action_hdl(ham_action_t *act) {
    if (act != NULL) {
        ham_action_handle_free(act);
    }
}

static char g_mount_path[256] = AEGIS_DEFAULT_MOUNT;
static char g_entity_name[128] = AEGIS_ENTITY_PRIMARY;
static char g_self_binary[256] = "/system/bin/aegis_sensor_rm";
static char g_fallback_binary[256] = "/system/bin/aegis_fallback_ctl";
static const char *g_pulse_sub_file = "/tmp/aegis_pulse_sub.txt";
static int g_enable_ham = 1;
static int g_allow_fault_inject = 0; /* Opt-in (-F) required for chaos devctls */
static int g_hb_interval_ms = 1000;
static int g_low_missed = 1;
static int g_high_missed = 2;
static int g_max_restarts = 2;
static int g_window_sec = 30;
static pid_t g_notify_pid = 0;
static int g_notify_chid = -1;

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

static int is_safe_arg_token(const char *s, int require_abs_path) {
    if (s == NULL || *s == '\0') {
        return 0;
    }
    if (require_abs_path && s[0] != '/') {
        return 0;
    }
    if (strstr(s, "..") != NULL) {
        return 0;
    }
    for (const unsigned char *p = (const unsigned char *)s; *p != '\0'; ++p) {
        if (!(isalnum(*p) || *p == '/' || *p == '_' || *p == '-' || *p == '.')) {
            return 0;
        }
    }
    return 1;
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

static void append_event(const char *event, const char *detail) {
    pthread_mutex_lock(&g_log_mu);
    FILE *fp = fopen(AEGIS_EVENT_LOG, "a");
    if (fp != NULL) {
        struct timespec ts;
        clock_gettime(CLOCK_MONOTONIC, &ts);
        fprintf(
            fp,
            "{\"ts_s\":%ld,\"component\":\"aegis_sensor_rm\",\"pid\":%d,\"gen\":%u,\"win_starts\":%u,\"event\":\"",
            (long)ts.tv_sec,
            (int)getpid(),
            (unsigned)g_generation,
            (unsigned)atomic_load(&g_window_starts)
        );
        fputs_json_escaped(fp, event ? event : "");
        fputs("\",\"detail\":\"", fp);
        fputs_json_escaped(fp, detail ? detail : "");
        fputs("\"}\n", fp);
        fclose(fp);
    }
    pthread_mutex_unlock(&g_log_mu);
}

/*
 * CLOCK_MONOTONIC sliding-window restart tracker:
 *   Line 1: total monotonic generation counter
 *   Line 2+: monotonic start timestamps (seconds) within g_window_sec
 * Restarts older than g_window_sec expire automatically instead of permanently
 * locking a long-running system into SAFE_FALLBACK.
 */
static void update_sliding_window_generation(void) {
    struct timespec now_ts;
    clock_gettime(CLOCK_MONOTONIC, &now_ts);
    int64_t now_s = (int64_t)now_ts.tv_sec;

    uint32_t total_gen = 0;
    int64_t kept[128];
    int kept_n = 0;

    FILE *fp = fopen(AEGIS_STATE_FILE, "r");
    if (fp != NULL) {
        unsigned long g = 0;
        if (fscanf(fp, "%lu", &g) == 1) {
            total_gen = (uint32_t)g;
        }
        long long ts_val = 0;
        while (kept_n < 127 && fscanf(fp, "%lld", &ts_val) == 1) {
            if (ts_val >= 0 && ts_val <= now_s && (now_s - (int64_t)ts_val) <= (int64_t)g_window_sec) {
                kept[kept_n++] = (int64_t)ts_val;
            }
        }
        fclose(fp);
    }

    total_gen++;
    kept[kept_n++] = now_s;
    g_generation = total_gen;
    atomic_store(&g_window_starts, (uint32_t)kept_n);
    g_window_ts_n = kept_n;
    for (int i = 0; i < kept_n; ++i) {
        g_window_ts[i] = kept[i];
    }

    /* Atomic write-temp + rename so a mid-write SIGKILL cannot corrupt state */
    char tmp_path[300];
    int n = snprintf(tmp_path, sizeof(tmp_path), "%s.%d.tmp", AEGIS_STATE_FILE, (int)getpid());
    if (n > 0 && n < (int)sizeof(tmp_path)) {
        int fd = open(tmp_path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
        if (fd >= 0) {
            FILE *wfp = fdopen(fd, "w");
            if (wfp != NULL) {
                fprintf(wfp, "%u\n", (unsigned)total_gen);
                for (int i = 0; i < kept_n; ++i) {
                    fprintf(wfp, "%lld\n", (long long)kept[i]);
                }
                if (fclose(wfp) == 0) {
                    rename(tmp_path, AEGIS_STATE_FILE);
                } else {
                    unlink(tmp_path);
                }
            } else {
                close(fd);
                unlink(tmp_path);
            }
        }
    }
}

static void handle_sigterm(int sig) {
    (void)sig;
    atomic_store(&g_running, 0);
}

static void install_signal_handlers(void) {
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = handle_sigterm;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0; /* Do not set SA_RESTART so dispatch_block() unblocks cleanly */
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGINT, &sa, NULL);
}

static void drop_unneeded_abilities(void) {
    /*
     * Least-privilege QNX 8.0 microkernel hardening:
     * HAM performs process restarts/escalations; this Resource Manager never
     * needs to spawn or fork child processes once initialized.
     * Deny across ROOT & NONROOT domains and lock irreversibly via PROCMGR_AOP_LOCK.
     */
    int rc = procmgr_ability(
        0,
        PROCMGR_ADN_ROOT | PROCMGR_ADN_NONROOT | PROCMGR_AOP_DENY | PROCMGR_AOP_LOCK | PROCMGR_AID_SPAWN,
        PROCMGR_ADN_ROOT | PROCMGR_ADN_NONROOT | PROCMGR_AOP_DENY | PROCMGR_AOP_LOCK | PROCMGR_AID_FORK,
        PROCMGR_AID_EOL
    );
    if (rc != EOK) {
        append_event("procmgr_ability_failed", strerror(rc));
    }
}

static int caller_is_privileged(resmgr_context_t *ctp) {
    struct _client_info *cinfo = NULL;
    if (ConnectClientInfoExt(ctp->info.scoid, &cinfo, 0) != 0 || cinfo == NULL) {
        return 0;
    }
    int is_root = (cinfo->cred.euid == 0);
    ClientInfoExtFree(&cinfo);
    return is_root;
}

static int caller_owns_pid_or_root(resmgr_context_t *ctp, pid_t target_pid) {
    struct _client_info *cinfo = NULL;
    if (ConnectClientInfoExt(ctp->info.scoid, &cinfo, 0) != 0 || cinfo == NULL) {
        return 0;
    }
    int ok = (cinfo->cred.euid == 0 || cinfo->pid == target_pid);
    ClientInfoExtFree(&cinfo);
    return ok;
}

static void load_persisted_pulse_sub(void) {
    if (g_notify_pid > 0 && g_notify_chid >= 0) {
        return;
    }
    FILE *fp = fopen(g_pulse_sub_file, "r");
    if (fp == NULL) {
        return;
    }
    int pid = 0;
    int chid = -1;
    if (fscanf(fp, "%d %d", &pid, &chid) == 2 && pid > 0 && chid >= 0) {
        /* Verify subscriber process still exists before arming pulse delivery */
        if (kill((pid_t)pid, 0) == 0) {
            g_notify_pid = (pid_t)pid;
            g_notify_chid = chid;
        }
    }
    fclose(fp);
}

static void save_persisted_pulse_sub(pid_t pid, int chid) {
    char tmp_path[128];
    snprintf(tmp_path, sizeof(tmp_path), "%s.%d.tmp", g_pulse_sub_file, (int)getpid());
    int fd = open(tmp_path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd >= 0) {
        char buf[64];
        int n = snprintf(buf, sizeof(buf), "%d %d\n", (int)pid, chid);
        if (n > 0 && write(fd, buf, (size_t)n) == n) {
            close(fd);
            rename(tmp_path, g_pulse_sub_file);
        } else {
            close(fd);
            unlink(tmp_path);
        }
    }
}

static void attach_pulse_actions_locked(void) {
    if (g_notify_pid <= 0 || g_notify_chid < 0 || !g_enable_ham) {
        return;
    }
    int escalate_next = ((int)atomic_load(&g_window_starts) > g_max_restarts);
    ham_condition_t *c_death = ham_condition_handle(0, g_entity_name, "on_death", 0);
    if (c_death != NULL) {
        ham_action_t *old_p1 = ham_action_handle(0, g_entity_name, "on_death", "pulse_restarted", 0);
        if (old_p1 != NULL) {
            ham_action_remove(old_p1, 0);
            ham_action_handle_free(old_p1);
        }
        ham_action_t *old_p2 = ham_action_handle(0, g_entity_name, "on_death", "pulse_escalated", 0);
        if (old_p2 != NULL) {
            ham_action_remove(old_p2, 0);
            ham_action_handle_free(old_p2);
        }
        ham_action_t *new_p = NULL;
        if (escalate_next) {
            new_p = ham_action_notify_pulse(c_death, "pulse_escalated", 0, g_notify_pid, g_notify_chid, AEGIS_PULSE_ESCALATED, (int)g_generation, 0);
        } else {
            new_p = ham_action_notify_pulse(c_death, "pulse_restarted", 0, g_notify_pid, g_notify_chid, AEGIS_PULSE_RM_DEATH, (int)g_generation, 0);
        }
        if (new_p != NULL) {
            ham_action_handle_free(new_p);
        }
        ham_condition_handle_free(c_death);
    }
    ham_condition_t *c_hb = ham_condition_handle(0, g_entity_name, "on_hb_missed_high", 0);
    if (c_hb != NULL) {
        ham_action_t *old_hb = ham_action_handle(0, g_entity_name, "on_hb_missed_high", "pulse_hb_miss", 0);
        if (old_hb != NULL) {
            ham_action_remove(old_hb, 0);
            ham_action_handle_free(old_hb);
        }
        ham_action_t *new_hb = ham_action_notify_pulse(c_hb, "pulse_hb_miss", 0, g_notify_pid, g_notify_chid, AEGIS_PULSE_HB_MISSED, (int)g_generation, 0);
        if (new_hb != NULL) {
            ham_action_handle_free(new_hb);
        }
        ham_condition_handle_free(c_hb);
    }
    ham_condition_t *c_state = ham_condition_handle(0, g_entity_name, "on_state_degraded", 0);
    if (c_state != NULL) {
        ham_action_t *old_st = ham_action_handle(0, g_entity_name, "on_state_degraded", "pulse_state_degraded", 0);
        if (old_st != NULL) {
            ham_action_remove(old_st, 0);
            ham_action_handle_free(old_st);
        }
        ham_action_t *new_st = ham_action_notify_pulse(c_state, "pulse_state_degraded", 0, g_notify_pid, g_notify_chid, AEGIS_PULSE_STATE_DEGRADED, (int)g_generation, 0);
        if (new_st != NULL) {
            ham_action_handle_free(new_st);
        }
        ham_condition_handle_free(c_state);
    }
    ham_condition_t *c_raise = ham_condition_handle(0, g_entity_name, "on_fault_raised", 0);
    if (c_raise != NULL) {
        ham_action_t *old_rs = ham_action_handle(0, g_entity_name, "on_fault_raised", "pulse_fault_raised", 0);
        if (old_rs != NULL) {
            ham_action_remove(old_rs, 0);
            ham_action_handle_free(old_rs);
        }
        ham_action_t *new_rs = ham_action_notify_pulse(c_raise, "pulse_fault_raised", 0, g_notify_pid, g_notify_chid, AEGIS_PULSE_FAULT_RAISED, (int)AEGIS_RAISE_SEV_WARN, 0);
        if (new_rs != NULL) {
            ham_action_handle_free(new_rs);
        }
        ham_condition_handle_free(c_raise);
    }
}

static int arm_ham_conditions_locked(void);
static int register_ham_policies(void);

static void maybe_rearm_after_window_cooldown(void) {
    if (!g_enable_ham) {
        return;
    }
    int rearmed = 0;
    pthread_mutex_lock(&g_ham_mu);
    if (atomic_load(&g_armed_escalate) && g_ehdl != NULL) {
        struct timespec now_ts;
        clock_gettime(CLOCK_MONOTONIC, &now_ts);
        int64_t now_s = (int64_t)now_ts.tv_sec;
        int kept = 0;
        for (int i = 0; i < g_window_ts_n; ++i) {
            if (g_window_ts[i] >= 0 && g_window_ts[i] <= now_s &&
                (now_s - g_window_ts[i]) <= (int64_t)g_window_sec) {
                g_window_ts[kept++] = g_window_ts[i];
            }
        }
        g_window_ts_n = kept;
        atomic_store(&g_window_starts, (uint32_t)kept);
        if (kept <= g_max_restarts) {
            if (arm_ham_conditions_locked() == 0) {
                atomic_store(&g_armed_escalate, 0);
                rearmed = 1;
            }
        }
    }
    pthread_mutex_unlock(&g_ham_mu);
    if (rearmed) {
        append_event("ham_window_recovered", "rearmed_for_restart");
    }
}

static void *heartbeat_worker(void *arg) {
    (void)arg;
    /*
     * Register with HAM from this worker thread AFTER main() starts dispatch_block().
     * This prevents a circular wait when HAM's ham_action_waitfor("/dev/aegis/telemetry")
     * sends _IO_STAT to our Resource Manager before tearing down the previous entity.
     */
    sleep_ms(50);
    int reg_rc = 0;
    int abilities_dropped = 0;
    if (g_enable_ham) {
        reg_rc = register_ham_policies();
    }
    if (reg_rc == 0) {
        while (atomic_load(&g_running)) {
            /* Re-arm ham_action_restart() after window cooldown BEFORE dropping PROCMGR_AID_SPAWN */
            maybe_rearm_after_window_cooldown();
            if (!abilities_dropped && !atomic_load(&g_armed_escalate)) {
                drop_unneeded_abilities();
                abilities_dropped = 1;
            }
            if (!atomic_load(&g_freeze_hb) && g_enable_ham) {
                pthread_mutex_lock(&g_ham_mu);
                int hrc = ham_heartbeat();
                pthread_mutex_unlock(&g_ham_mu);
                if (hrc == 0) {
                    atomic_fetch_add(&g_hb_count, 1U);
                }
            }
            /* Send heartbeat ahead of HAMHBEATMIN period using nanosleep() (safe for >= 1000 ms) */
            int sleep_period_ms = (int)(((uint64_t)g_hb_interval_ms * 4ULL) / 5ULL);
            sleep_ms(sleep_period_ms > 50 ? sleep_period_ms : 50);
        }
    }
    /* Always drop & lock unneeded abilities even if HAM registration failed */
    if (!abilities_dropped) {
        drop_unneeded_abilities();
    }
    return NULL;
}

static void fill_frame(aegis_telemetry_frame_t *frame) {
    memset(frame, 0, sizeof(*frame));
    frame->magic = AEGIS_FRAME_MAGIC;
    frame->seq = atomic_fetch_add(&g_seq, 1U) + 1U;
    frame->server_pid = (int32_t)getpid();
    frame->generation = g_generation;
    frame->mode = AEGIS_MODE_PRIMARY;
    frame->sensor_milli = 24000 + (int32_t)((frame->seq % 100U) * 10U);
    frame->hb_count = atomic_load(&g_hb_count);
    frame->config_gain = atomic_load(&g_config_gain);
}

static int io_read_handler(resmgr_context_t *ctp, io_read_t *msg, RESMGR_OCB_T *ocb) {
    aegis_ocb_t *aocb = (aegis_ocb_t *)ocb;
    iofunc_ocb_t *iocb = &aocb->hdr;
    int status = iofunc_read_verify(ctp, msg, iocb, NULL);
    if (status != EOK) {
        return status;
    }
    if ((msg->i.xtype & _IO_XTYPE_MASK) != _IO_XTYPE_NONE) {
        return ENOSYS;
    }
    if (iocb->offset == 0 || aocb->read_len <= 0) {
        aegis_telemetry_frame_t frame;
        fill_frame(&frame);
        int len = snprintf(
            aocb->read_buf,
            sizeof(aocb->read_buf),
            "{\"magic\":%u,\"seq\":%u,\"pid\":%d,\"gen\":%u,\"mode\":\"PRIMARY\",\"sensor_milli\":%d,\"hb\":%u,\"config_gain\":%u}\n",
            (unsigned)frame.magic,
            (unsigned)frame.seq,
            (int)frame.server_pid,
            (unsigned)frame.generation,
            (int)frame.sensor_milli,
            (unsigned)frame.hb_count,
            (unsigned)frame.config_gain
        );
        if (len < 0) {
            return EIO;
        }
        if (len >= (int)sizeof(aocb->read_buf)) {
            len = (int)sizeof(aocb->read_buf) - 1;
        }
        aocb->read_len = len;
    }
    if (iocb->offset >= aocb->read_len) {
        iocb->offset = 0;
        aocb->read_len = 0;
        _IO_SET_READ_NBYTES(ctp, 0);
        return _RESMGR_NPARTS(0);
    }
    off_t prev_offset = iocb->offset;
    size_t avail = (size_t)(aocb->read_len - prev_offset);
    size_t nbytes = msg->i.nbytes < avail ? (size_t)msg->i.nbytes : avail;
    iocb->offset += (off_t)nbytes;
    /* Reply directly from per-OCB snapshot buffer (safe across concurrent chunked reads & zero dangling stack iov) */
    if (MsgReply(ctp->rcvid, (long)nbytes, aocb->read_buf + prev_offset, nbytes) == -1) {
        return errno;
    }
    return _RESMGR_NOREPLY;
}

static void *segv_trigger_thread(void *arg) {
    (void)arg;
    sleep_ms(30);
    raise(SIGSEGV);
    return NULL;
}

static int io_devctl_handler(resmgr_context_t *ctp, io_devctl_t *msg, RESMGR_OCB_T *ocb) {
    iofunc_ocb_t *iocb = (iofunc_ocb_t *)ocb;
    int status = iofunc_devctl_default(ctp, msg, iocb);
    if (status != _RESMGR_DEFAULT) {
        return status;
    }

    switch (msg->i.dcmd) {
        case DCMD_AEGIS_GET_FRAME: {
            if (sizeof(msg->o) + sizeof(aegis_telemetry_frame_t) > (size_t)ctp->msg_max_size) {
                return EMSGSIZE;
            }
            memset(&msg->o, 0, sizeof(msg->o));
            aegis_telemetry_frame_t *out = (aegis_telemetry_frame_t *)_DEVCTL_DATA(msg->o);
            fill_frame(out);
            msg->o.ret_val = 0;
            msg->o.nbytes = sizeof(*out);
            return _RESMGR_PTR(ctp, &msg->o, sizeof(msg->o) + sizeof(*out));
        }
        case DCMD_AEGIS_SET_CONFIG: {
            if (!caller_is_privileged(ctp)) {
                return EPERM;
            }
            if (msg->i.nbytes < sizeof(uint32_t) || (size_t)ctp->size < sizeof(msg->i) + sizeof(uint32_t)) {
                return EINVAL;
            }
            uint32_t *gain_in = (uint32_t *)_DEVCTL_DATA(msg->i);
            if (*gain_in < 1U || *gain_in > 10000U) {
                return EINVAL;
            }
            atomic_store(&g_config_gain, *gain_in);
            char detail[64];
            snprintf(detail, sizeof(detail), "config_gain=%u", (unsigned)*gain_in);
            append_event("config_synced", detail);
            memset(&msg->o, 0, sizeof(msg->o));
            msg->o.ret_val = 0;
            msg->o.nbytes = 0;
            return _RESMGR_PTR(ctp, &msg->o, sizeof(msg->o));
        }
        case DCMD_AEGIS_SUBSCRIBE_PULSE: {
            if (!caller_is_privileged(ctp)) {
                return EPERM;
            }
            if (msg->i.nbytes < sizeof(aegis_pulse_sub_t) || (size_t)ctp->size < sizeof(msg->i) + sizeof(aegis_pulse_sub_t)) {
                return EINVAL;
            }
            aegis_pulse_sub_t *sub = (aegis_pulse_sub_t *)_DEVCTL_DATA(msg->i);
            if (sub->pid <= 0 || sub->chid < 0) {
                return EINVAL;
            }
            if (!caller_owns_pid_or_root(ctp, (pid_t)sub->pid)) {
                return EPERM;
            }
            pthread_mutex_lock(&g_ham_mu);
            int changed = (g_notify_pid != (pid_t)sub->pid || g_notify_chid != (int)sub->chid);
            g_notify_pid = (pid_t)sub->pid;
            g_notify_chid = (int)sub->chid;
            save_persisted_pulse_sub(g_notify_pid, g_notify_chid);
            if (g_enable_ham && g_ehdl != NULL) {
                /* Attach pulse notifications onto existing conditions without disturbing restart_primary */
                attach_pulse_actions_locked();
            }
            pthread_mutex_unlock(&g_ham_mu);
            if (changed) {
                char detail[96];
                snprintf(detail, sizeof(detail), "pulse_target pid=%d chid=%d", (int)g_notify_pid, g_notify_chid);
                append_event("pulse_subscribed", detail);
            }
            memset(&msg->o, 0, sizeof(msg->o));
            msg->o.ret_val = 0;
            msg->o.nbytes = 0;
            return _RESMGR_PTR(ctp, &msg->o, sizeof(msg->o));
        }
        case DCMD_AEGIS_FREEZE_HB: {
            if (!g_allow_fault_inject || !caller_is_privileged(ctp)) {
                return EPERM;
            }
            atomic_store(&g_freeze_hb, 1);
            append_event("heartbeat_frozen", "CONDHBEATMISSEDHIGH fault injected via devctl");
            memset(&msg->o, 0, sizeof(msg->o));
            msg->o.ret_val = 0;
            msg->o.nbytes = 0;
            return _RESMGR_PTR(ctp, &msg->o, sizeof(msg->o));
        }
        case DCMD_AEGIS_RESUME_HB: {
            if (!g_allow_fault_inject || !caller_is_privileged(ctp)) {
                return EPERM;
            }
            atomic_store(&g_freeze_hb, 0);
            append_event("heartbeat_resumed", "heartbeat loop resumed");
            memset(&msg->o, 0, sizeof(msg->o));
            msg->o.ret_val = 0;
            msg->o.nbytes = 0;
            return _RESMGR_PTR(ctp, &msg->o, sizeof(msg->o));
        }
        case DCMD_AEGIS_TRIGGER_SEGV: {
            if (!g_allow_fault_inject || !caller_is_privileged(ctp)) {
                return EPERM;
            }
            append_event("sigsegv_injected", "deliberate SIGSEGV crash triggered via devctl");
            pthread_t tid;
            pthread_attr_t pattr;
            pthread_attr_init(&pattr);
            pthread_attr_setdetachstate(&pattr, PTHREAD_CREATE_DETACHED);
            int prc = pthread_create(&tid, &pattr, segv_trigger_thread, NULL);
            pthread_attr_destroy(&pattr);
            if (prc != 0) {
                return prc;
            }
            memset(&msg->o, 0, sizeof(msg->o));
            msg->o.ret_val = 0;
            msg->o.nbytes = 0;
            return _RESMGR_PTR(ctp, &msg->o, sizeof(msg->o));
        }
        case DCMD_AEGIS_RAISE_FAULT: {
            if (!g_allow_fault_inject || !caller_is_privileged(ctp)) {
                return EPERM;
            }
            int rc_state = -1;
            int rc_raise = -1;
            pthread_mutex_lock(&g_ham_mu);
            if (g_enable_ham && g_ehdl != NULL) {
                /* Trigger CONDSTATE (HEALTHY -> DEGRADED) and CONDRAISE (sensor drift) in HAM */
                rc_state = ham_entity_condition_state(g_ehdl, AEGIS_HSTATE_DEGRADED, 0);
                rc_raise = ham_entity_condition_raise(
                    g_ehdl,
                    AEGIS_RAISE_TYPE_DRIFT,
                    AEGIS_RAISE_CLASS_SENSOR,
                    AEGIS_RAISE_SEV_WARN,
                    0
                );
                /* Return entity state to prior state so subsequent faults can re-trigger */
                int escalate_next = ((int)atomic_load(&g_window_starts) > g_max_restarts);
                (void)ham_entity_condition_state(
                    g_ehdl,
                    escalate_next ? AEGIS_HSTATE_DEGRADED : AEGIS_HSTATE_HEALTHY,
                    0
                );
            }
            pthread_mutex_unlock(&g_ham_mu);
            char detail[96];
            snprintf(detail, sizeof(detail), "state_rc=%d raise_rc=%d", rc_state, rc_raise);
            append_event("ham_fault_raised", detail);
            memset(&msg->o, 0, sizeof(msg->o));
            msg->o.ret_val = (rc_state == 0 && rc_raise == 0) ? 0 : EIO;
            msg->o.nbytes = 0;
            return _RESMGR_PTR(ctp, &msg->o, sizeof(msg->o));
        }
        default:
            return ENOTTY;
    }
}

static int arm_ham_conditions_locked(void) {
    if (g_ehdl == NULL) {
        return -1;
    }

    /* Build deterministic restart command preserving CLI flags (-e, -w, -F, -N, -C) */
    char restart_cmd[1024];
    char fallback_cmd[768];
    const char *fault_flag = g_allow_fault_inject ? " -F" : "";
    int rlen;
    if (g_notify_pid > 0 && g_notify_chid >= 0) {
        rlen = snprintf(
            restart_cmd,
            sizeof(restart_cmd),
            "%s -p %s -e %s -i %d -l %d -h %d -m %d -w %d -f %s -N %d -C %d%s",
            g_self_binary,
            g_mount_path,
            g_entity_name,
            g_hb_interval_ms,
            g_low_missed,
            g_high_missed,
            g_max_restarts,
            g_window_sec,
            g_fallback_binary,
            (int)g_notify_pid,
            g_notify_chid,
            fault_flag
        );
    } else {
        rlen = snprintf(
            restart_cmd,
            sizeof(restart_cmd),
            "%s -p %s -e %s -i %d -l %d -h %d -m %d -w %d -f %s%s",
            g_self_binary,
            g_mount_path,
            g_entity_name,
            g_hb_interval_ms,
            g_low_missed,
            g_high_missed,
            g_max_restarts,
            g_window_sec,
            g_fallback_binary,
            fault_flag
        );
    }
    int flen = snprintf(fallback_cmd, sizeof(fallback_cmd), "%s -p %s", g_fallback_binary, g_mount_path);
    if (rlen < 0 || rlen >= (int)sizeof(restart_cmd) || flen < 0 || flen >= (int)sizeof(fallback_cmd)) {
        append_event("ham_cmd_truncated", "restart or fallback command exceeded buffer");
        return -1;
    }

    int escalate_next = ((int)atomic_load(&g_window_starts) > g_max_restarts);

    /* Remove stale conditions if re-attaching or updating pulse subscription */
    ham_condition_t *old_death = ham_condition_handle(0, g_entity_name, "on_death", 0);
    if (old_death != NULL) {
        ham_condition_remove(old_death, 0);
        ham_condition_handle_free(old_death);
    }
    ham_condition_t *old_hb = ham_condition_handle(0, g_entity_name, "on_hb_missed_high", 0);
    if (old_hb != NULL) {
        ham_condition_remove(old_hb, 0);
        ham_condition_handle_free(old_hb);
    }
    ham_condition_t *old_state = ham_condition_handle(0, g_entity_name, "on_state_degraded", 0);
    if (old_state != NULL) {
        ham_condition_remove(old_state, 0);
        ham_condition_handle_free(old_state);
    }
    ham_condition_t *old_raise = ham_condition_handle(0, g_entity_name, "on_fault_raised", 0);
    if (old_raise != NULL) {
        ham_condition_remove(old_raise, 0);
        ham_condition_handle_free(old_raise);
    }

    ham_condition_t *c_death = ham_condition(g_ehdl, CONDDEATH, "on_death", 0);
    ham_condition_t *c_hb = ham_condition(g_ehdl, CONDHBEATMISSEDHIGH, "on_hb_missed_high", 0);
    ham_condition_t *c_state = ham_condition_state(
        g_ehdl,
        "on_state_degraded",
        AEGIS_HSTATE_HEALTHY,
        AEGIS_HSTATE_DEGRADED,
        0
    );
    ham_condition_t *c_raise = ham_condition_raise(
        g_ehdl,
        "on_fault_raised",
        AEGIS_RAISE_TYPE_DRIFT,
        AEGIS_RAISE_CLASS_SENSOR,
        AEGIS_RAISE_SEV_WARN,
        0
    );

    int armed_death_ok = 0;
    if (c_death != NULL) {
        if (escalate_next) {
            free_action_hdl(ham_action_log(c_death, "log_escalate", "Restart budget exhausted; escalating to safe fallback", 1, 1, 0));
            ham_action_t *act = ham_action_execute(c_death, "exec_fallback", fallback_cmd, 0);
            if (act != NULL) {
                armed_death_ok = 1;
                ham_action_handle_free(act);
            } else {
                char errbuf[128];
                snprintf(errbuf, sizeof(errbuf), "ham_action_execute failed errno=%d (%s)", errno, strerror(errno));
                append_event("ham_action_execute_failed", errbuf);
            }
            free_action_hdl(ham_action_waitfor(c_death, "wait_fallback_dev", g_mount_path, 5000, 0));
            if (g_notify_pid > 0 && g_notify_chid >= 0) {
                free_action_hdl(ham_action_notify_pulse(c_death, "pulse_escalated", 0, g_notify_pid, g_notify_chid, AEGIS_PULSE_ESCALATED, (int)g_generation, 0));
            }
        } else {
            free_action_hdl(ham_action_log(c_death, "log_restart", "CONDDEATH detected; restarting primary Resource Manager", 1, 1, 0));
            ham_action_t *act = ham_action_restart(c_death, "restart_primary", restart_cmd, 0);
            if (act != NULL) {
                armed_death_ok = 1;
                ham_action_fail_execute(act, "fail_exec_fallback", fallback_cmd, 0);
                ham_action_handle_free(act);
            } else {
                char errbuf[128];
                snprintf(errbuf, sizeof(errbuf), "ham_action_restart failed errno=%d (%s)", errno, strerror(errno));
                append_event("ham_action_restart_failed", errbuf);
            }
            free_action_hdl(ham_action_waitfor(c_death, "wait_primary_dev", g_mount_path, 5000, 0));
            if (g_notify_pid > 0 && g_notify_chid >= 0) {
                free_action_hdl(ham_action_notify_pulse(c_death, "pulse_restarted", 0, g_notify_pid, g_notify_chid, AEGIS_PULSE_RM_DEATH, (int)g_generation, 0));
            }
        }
        ham_condition_handle_free(c_death);
    } else {
        append_event("ham_condition_death_failed", strerror(errno));
    }

    if (c_hb != NULL) {
        free_action_hdl(ham_action_log(c_hb, "log_hb_miss", "CONDHBEATMISSEDHIGH detected; terminating frozen Resource Manager via SIGKILL", 1, 1, 0));
        /* A deadlocked process is still alive: HAM sends SIGKILL so CONDDEATH triggers clean restart/escalation */
        free_action_hdl(ham_action_notify_signal(c_hb, "kill_frozen_rm", 0, getpid(), SIGKILL, 0, 0, 0));
        if (g_notify_pid > 0 && g_notify_chid >= 0) {
            free_action_hdl(ham_action_notify_pulse(c_hb, "pulse_hb_miss", 0, g_notify_pid, g_notify_chid, AEGIS_PULSE_HB_MISSED, (int)g_generation, 0));
        }
        ham_condition_handle_free(c_hb);
    }

    if (c_state != NULL) {
        free_action_hdl(ham_action_log(c_state, "log_state_degraded", "CONDSTATE HEALTHY->DEGRADED transition reported to HAM", 1, 1, 0));
        if (g_notify_pid > 0 && g_notify_chid >= 0) {
            free_action_hdl(ham_action_notify_pulse(c_state, "pulse_state_degraded", 0, g_notify_pid, g_notify_chid, AEGIS_PULSE_STATE_DEGRADED, (int)g_generation, 0));
        }
        ham_condition_handle_free(c_state);
    }

    if (c_raise != NULL) {
        free_action_hdl(ham_action_log(c_raise, "log_fault_raised", "CONDRAISE internal sensor drift fault reported to HAM", 1, 1, 0));
        if (g_notify_pid > 0 && g_notify_chid >= 0) {
            free_action_hdl(ham_action_notify_pulse(c_raise, "pulse_fault_raised", 0, g_notify_pid, g_notify_chid, AEGIS_PULSE_FAULT_RAISED, (int)AEGIS_RAISE_SEV_WARN, 0));
        }
        ham_condition_handle_free(c_raise);
    }

    atomic_store(&g_armed_escalate, escalate_next);
    ham_entity_condition_state(g_ehdl, escalate_next ? AEGIS_HSTATE_DEGRADED : AEGIS_HSTATE_HEALTHY, 0);
    return armed_death_ok ? 0 : -1;
}

static int register_ham_policies(void) {
    pthread_mutex_lock(&g_ham_mu);
    if (ham_connect(0) == -1) {
        pthread_mutex_unlock(&g_ham_mu);
        append_event("ham_connect_failed", strerror(errno));
        return -1;
    }
    g_ham_connected = 1;

    uint64_t hb_ns = (uint64_t)g_hb_interval_ms * 1000000ULL;
    if (hb_ns < HAMHBEATMIN) {
        hb_ns = HAMHBEATMIN;
    }

    ham_entity_t *ehdl = NULL;
    for (int attempt = 0; attempt < 25; ++attempt) {
        ehdl = ham_attach_self(
            g_entity_name,
            hb_ns,
            g_low_missed,
            g_high_missed,
            0
        );
        if (ehdl != NULL) {
            break;
        }
        if (errno != EEXIST) {
            break;
        }
        /* Wait for HAM to finish tearing down the previous generation's entity entry */
        pthread_mutex_unlock(&g_ham_mu);
        sleep_ms(50);
        pthread_mutex_lock(&g_ham_mu);
    }
    if (ehdl == NULL) {
        int err = errno;
        pthread_mutex_unlock(&g_ham_mu);
        char errbuf[128];
        snprintf(errbuf, sizeof(errbuf), "ham_attach_self failed errno=%d (%s)", err, strerror(err));
        append_event("ham_attach_self_failed", errbuf);
        return -1;
    }

    g_ehdl = ehdl;
    int rc = arm_ham_conditions_locked();
    pthread_mutex_unlock(&g_ham_mu);

    if (rc == 0) {
        int escalate_next = ((int)g_window_starts > g_max_restarts);
        append_event("ham_attached", escalate_next ? "armed_for_escalation" : "armed_for_restart");
    }
    return rc;
}

int main(int argc, char **argv) {
    int opt;
    while ((opt = getopt(argc, argv, "p:e:i:l:h:m:w:f:N:C:UF")) != -1) {
        switch (opt) {
            case 'p':
                if (!is_safe_arg_token(optarg, 1)) {
                    fprintf(stderr, "aegis_sensor_rm: invalid mount path '%s'\n", optarg);
                    return EXIT_FAILURE;
                }
                snprintf(g_mount_path, sizeof(g_mount_path), "%s", optarg);
                break;
            case 'e':
                if (!is_safe_arg_token(optarg, 0)) {
                    fprintf(stderr, "aegis_sensor_rm: invalid entity name '%s'\n", optarg);
                    return EXIT_FAILURE;
                }
                snprintf(g_entity_name, sizeof(g_entity_name), "%s", optarg);
                break;
            case 'i':
                g_hb_interval_ms = parse_int_range(optarg, 1000, 60000, 1000);
                break;
            case 'l':
                g_low_missed = parse_int_range(optarg, 0, 50, 1);
                break;
            case 'h':
                g_high_missed = parse_int_range(optarg, 1, 50, 2);
                break;
            case 'm':
                g_max_restarts = parse_int_range(optarg, 0, 100, 2);
                break;
            case 'w':
                g_window_sec = parse_int_range(optarg, 1, 3600, 30);
                break;
            case 'f':
                if (!is_safe_arg_token(optarg, 1)) {
                    fprintf(stderr, "aegis_sensor_rm: invalid fallback binary path '%s'\n", optarg);
                    return EXIT_FAILURE;
                }
                snprintf(g_fallback_binary, sizeof(g_fallback_binary), "%s", optarg);
                break;
            case 'N':
                g_notify_pid = (pid_t)parse_int_range(optarg, 1, INT_MAX, 0);
                break;
            case 'C':
                g_notify_chid = parse_int_range(optarg, 0, INT_MAX, -1);
                break;
            case 'U':
                g_enable_ham = 0; /* Unguarded baseline mode */
                break;
            case 'F':
                g_allow_fault_inject = 1; /* Explicit opt-in for chaos fault-injection devctls */
                break;
            default:
                break;
        }
    }
    if (g_high_missed <= g_low_missed) {
        g_high_missed = g_low_missed + 1;
    }
    if (argc > 0 && argv[0] != NULL && is_safe_arg_token(argv[0], 1)) {
        snprintf(g_self_binary, sizeof(g_self_binary), "%s", argv[0]);
    }

    install_signal_handlers();

    update_sliding_window_generation();
    load_persisted_pulse_sub();

    dispatch_t *dpp = dispatch_create();
    if (dpp == NULL) {
        perror("dispatch_create");
        return EXIT_FAILURE;
    }

    resmgr_attr_t rattr;
    memset(&rattr, 0, sizeof(rattr));
    rattr.nparts_max = 1;
    rattr.msg_max_size = 2048;

    resmgr_connect_funcs_t connect_funcs;
    resmgr_io_funcs_t io_funcs;
    iofunc_attr_t attr;
    iofunc_mount_t mount;
    static iofunc_funcs_t ocb_funcs = {
        .nfuncs = _IOFUNC_NFUNCS,
        .ocb_calloc = aegis_ocb_calloc,
        .ocb_free = aegis_ocb_free,
    };
    memset(&mount, 0, sizeof(mount));
    mount.funcs = &ocb_funcs;
    iofunc_func_init(_RESMGR_CONNECT_NFUNCS, &connect_funcs, _RESMGR_IO_NFUNCS, &io_funcs);
    io_funcs.read = io_read_handler;
    io_funcs.devctl = io_devctl_handler;
    iofunc_attr_init(&attr, S_IFNAM | 0660, 0, 0);
    attr.mount = &mount;

    int resmgr_id = resmgr_attach(
        dpp,
        &rattr,
        g_mount_path,
        _FTYPE_ANY,
        0,
        &connect_funcs,
        &io_funcs,
        &attr
    );
    if (resmgr_id == -1) {
        perror("resmgr_attach");
        return EXIT_FAILURE;
    }

    append_event("rm_started", g_enable_ham ? "managed_by_ham" : "unguarded_baseline");

    pthread_t hb_tid = 0;
    int hb_started = 0;
    if (g_enable_ham) {
        /* Block SIGTERM/SIGINT in worker thread so graceful shutdown always wakes main() dispatch_block() */
        sigset_t block_set, old_set;
        sigemptyset(&block_set);
        sigaddset(&block_set, SIGTERM);
        sigaddset(&block_set, SIGINT);
        pthread_sigmask(SIG_BLOCK, &block_set, &old_set);
        int prc = pthread_create(&hb_tid, NULL, heartbeat_worker, NULL);
        pthread_sigmask(SIG_SETMASK, &old_set, NULL);
        if (prc == 0) {
            hb_started = 1;
        } else {
            append_event("hb_thread_failed", "pthread_create failed");
        }
    } else {
        drop_unneeded_abilities();
    }

    dispatch_context_t *ctp = dispatch_context_alloc(dpp);
    if (ctp == NULL) {
        perror("dispatch_context_alloc");
        atomic_store(&g_running, 0);
        if (hb_started) {
            pthread_join(hb_tid, NULL);
        }
        resmgr_detach(dpp, resmgr_id, 0);
        return EXIT_FAILURE;
    }

    while (atomic_load(&g_running)) {
        dispatch_context_t *next = dispatch_block(ctp);
        if (next == NULL) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        ctp = next;
        dispatch_handler(ctp);
    }

    if (hb_started) {
        pthread_join(hb_tid, NULL);
    }
    pthread_mutex_lock(&g_ham_mu);
    if (g_ehdl != NULL) {
        /* Detach cleanly on intentional SIGTERM so HAM does not treat graceful stop as CONDDEATH */
        (void)ham_detach_self(g_ehdl, 0);
        ham_entity_handle_free(g_ehdl);
        g_ehdl = NULL;
    }
    if (g_ham_connected) {
        ham_disconnect(0);
        g_ham_connected = 0;
    }
    pthread_mutex_unlock(&g_ham_mu);
    dispatch_context_free(ctp);
    resmgr_detach(dpp, resmgr_id, 0);
    dispatch_destroy(dpp);
    return EXIT_SUCCESS;
}
