/*
 * QNX-HAM Studio — Primary Self-Healing Telemetry Resource Manager (QNX OS 8.0)
 *
 * Demonstrates native QNX 8.0 microkernel + High Availability Manager APIs:
 *   - resmgr_attach(), dispatch_create(), iofunc_*()
 *   - ham_connect(), ham_attach_self(), ham_heartbeat(), ham_condition(),
 *     ham_action_restart(), ham_action_execute(), ham_action_waitfor(),
 *     ham_action_notify_pulse(), ham_action_log(), ham_entity_condition_state()
 *
 * Copyright 2026 Xuliu Tang (Apache-2.0)
 */
#include <errno.h>
#include <fcntl.h>
#include <ha/ham.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/iofunc.h>
#include <sys/dispatch.h>
#include <sys/neutrino.h>
#include <time.h>
#include <unistd.h>

#include "aegis_proto.h"

static volatile sig_atomic_t g_running = 1;
static volatile sig_atomic_t g_freeze_hb = 0;
static volatile uint32_t g_seq = 0;
static volatile uint32_t g_hb_count = 0;
static uint32_t g_generation = 1;

static char g_mount_path[256] = AEGIS_DEFAULT_MOUNT;
static char g_entity_name[128] = AEGIS_ENTITY_PRIMARY;
static char g_self_binary[256] = "/system/bin/aegis_sensor_rm";
static char g_fallback_binary[256] = "/system/bin/aegis_fallback_ctl";
static int g_enable_ham = 1;
static int g_hb_interval_ms = 1000;
static int g_low_missed = 1;
static int g_high_missed = 2;
static int g_max_restarts = 2;
static pid_t g_notify_pid = 0;
static int g_notify_chid = -1;

static void append_event(const char *event, const char *detail) {
    FILE *fp = fopen(AEGIS_EVENT_LOG, "a");
    if (fp == NULL) {
        return;
    }
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    fprintf(
        fp,
        "{\"ts_s\":%ld,\"component\":\"aegis_sensor_rm\",\"pid\":%d,\"gen\":%u,\"event\":\"%s\",\"detail\":\"%s\"}\n",
        (long)ts.tv_sec,
        (int)getpid(),
        (unsigned)g_generation,
        event,
        detail ? detail : ""
    );
    fclose(fp);
}

static uint32_t bump_generation(void) {
    uint32_t gen = 0;
    FILE *fp = fopen(AEGIS_STATE_FILE, "r");
    if (fp != NULL) {
        if (fscanf(fp, "%u", &gen) != 1) {
            gen = 0;
        }
        fclose(fp);
    }
    gen++;
    fp = fopen(AEGIS_STATE_FILE, "w");
    if (fp != NULL) {
        fprintf(fp, "%u\n", gen);
        fclose(fp);
    }
    return gen;
}

static void handle_sigterm(int sig) {
    (void)sig;
    g_running = 0;
}

static int register_ham_policies(void);

static void *heartbeat_worker(void *arg) {
    (void)arg;
    /*
     * Register with HAM from this worker thread AFTER main() starts dispatch_block().
     * This prevents a circular wait when HAM's ham_action_waitfor("/dev/aegis/telemetry")
     * sends _IO_STAT to our Resource Manager before tearing down the previous entity.
     */
    usleep(50000);
    if (g_enable_ham && register_ham_policies() != 0) {
        return NULL;
    }
    while (g_running) {
        if (!g_freeze_hb && g_enable_ham) {
            if (ham_heartbeat() == 0) {
                g_hb_count++;
            }
        }
        /* Send heartbeat slightly ahead of HAMHBEATMIN period to avoid edge jitter */
        usleep((useconds_t)((g_hb_interval_ms * 800U)));
    }
    return NULL;
}

static void fill_frame(aegis_telemetry_frame_t *frame) {
    memset(frame, 0, sizeof(*frame));
    frame->magic = AEGIS_FRAME_MAGIC;
    frame->seq = ++g_seq;
    frame->server_pid = (int32_t)getpid();
    frame->generation = g_generation;
    frame->mode = AEGIS_MODE_PRIMARY;
    frame->sensor_milli = 24000 + (int32_t)((frame->seq % 100U) * 10U);
    frame->hb_count = g_hb_count;
}

static int io_read_handler(resmgr_context_t *ctp, io_read_t *msg, RESMGR_OCB_T *ocb) {
    iofunc_ocb_t *iocb = (iofunc_ocb_t *)ocb;
    int status = iofunc_read_verify(ctp, msg, iocb, NULL);
    if (status != EOK) {
        return status;
    }
    if ((msg->i.xtype & _IO_XTYPE_MASK) != _IO_XTYPE_NONE) {
        return ENOSYS;
    }
    aegis_telemetry_frame_t frame;
    fill_frame(&frame);
    char text[256];
    int len = snprintf(
        text,
        sizeof(text),
        "{\"magic\":%u,\"seq\":%u,\"pid\":%d,\"gen\":%u,\"mode\":\"PRIMARY\",\"sensor_milli\":%d,\"hb\":%u}\n",
        (unsigned)frame.magic,
        (unsigned)frame.seq,
        (int)frame.server_pid,
        (unsigned)frame.generation,
        (int)frame.sensor_milli,
        (unsigned)frame.hb_count
    );
    if (len < 0) {
        return EIO;
    }
    if (iocb->offset >= len) {
        iocb->offset = 0;
        _IO_SET_READ_NBYTES(ctp, 0);
        return _RESMGR_NPARTS(0);
    }
    size_t avail = (size_t)(len - iocb->offset);
    size_t nbytes = msg->i.nbytes < avail ? (size_t)msg->i.nbytes : avail;
    SETIOV(ctp->iov, text + iocb->offset, nbytes);
    iocb->offset += (off_t)nbytes;
    _IO_SET_READ_NBYTES(ctp, nbytes);
    return _RESMGR_NPARTS(1);
}

static void *segv_trigger_thread(void *arg) {
    (void)arg;
    usleep(30000);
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
            aegis_telemetry_frame_t *out = (aegis_telemetry_frame_t *)_DEVCTL_DATA(msg->o);
            fill_frame(out);
            memset(&msg->o, 0, sizeof(msg->o));
            msg->o.ret_val = 0;
            msg->o.nbytes = sizeof(*out);
            return _RESMGR_PTR(ctp, &msg->o, sizeof(msg->o) + sizeof(*out));
        }
        case DCMD_AEGIS_FREEZE_HB: {
            g_freeze_hb = 1;
            append_event("heartbeat_frozen", "CONDHBEATMISSEDHIGH fault injected via devctl");
            memset(&msg->o, 0, sizeof(msg->o));
            msg->o.ret_val = 0;
            msg->o.nbytes = 0;
            return _RESMGR_PTR(ctp, &msg->o, sizeof(msg->o));
        }
        case DCMD_AEGIS_RESUME_HB: {
            g_freeze_hb = 0;
            append_event("heartbeat_resumed", "heartbeat loop resumed");
            memset(&msg->o, 0, sizeof(msg->o));
            msg->o.ret_val = 0;
            msg->o.nbytes = 0;
            return _RESMGR_PTR(ctp, &msg->o, sizeof(msg->o));
        }
        case DCMD_AEGIS_TRIGGER_SEGV: {
            append_event("sigsegv_injected", "deliberate SIGSEGV crash triggered via devctl");
            pthread_t tid;
            pthread_attr_t pattr;
            pthread_attr_init(&pattr);
            pthread_attr_setdetachstate(&pattr, PTHREAD_CREATE_DETACHED);
            pthread_create(&tid, &pattr, segv_trigger_thread, NULL);
            pthread_attr_destroy(&pattr);
            memset(&msg->o, 0, sizeof(msg->o));
            msg->o.ret_val = 0;
            msg->o.nbytes = 0;
            return _RESMGR_PTR(ctp, &msg->o, sizeof(msg->o));
        }
        default:
            return ENOTTY;
    }
}

static int register_ham_policies(void) {
    if (ham_connect(0) == -1) {
        append_event("ham_connect_failed", strerror(errno));
        return -1;
    }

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
        usleep(50000);
    }
    if (ehdl == NULL) {
        char errbuf[128];
        snprintf(errbuf, sizeof(errbuf), "ham_attach_self failed errno=%d (%s)", errno, strerror(errno));
        append_event("ham_attach_self_failed", errbuf);
        return -1;
    }

    /* Build deterministic restart command preserving our CLI flags */
    char restart_cmd[1024];
    char fallback_cmd[768];
    if (g_notify_pid > 0 && g_notify_chid >= 0) {
        snprintf(
            restart_cmd,
            sizeof(restart_cmd),
            "%s -p %s -i %d -l %d -h %d -m %d -f %s -N %d -C %d",
            g_self_binary,
            g_mount_path,
            g_hb_interval_ms,
            g_low_missed,
            g_high_missed,
            g_max_restarts,
            g_fallback_binary,
            (int)g_notify_pid,
            g_notify_chid
        );
    } else {
        snprintf(
            restart_cmd,
            sizeof(restart_cmd),
            "%s -p %s -i %d -l %d -h %d -m %d -f %s",
            g_self_binary,
            g_mount_path,
            g_hb_interval_ms,
            g_low_missed,
            g_high_missed,
            g_max_restarts,
            g_fallback_binary
        );
    }
    snprintf(fallback_cmd, sizeof(fallback_cmd), "%s -p %s", g_fallback_binary, g_mount_path);

    int escalate_next = ((int)g_generation > g_max_restarts);

    /* Remove stale conditions if re-attaching under the same entity name */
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

    ham_condition_t *c_death = ham_condition(ehdl, CONDDEATH, "on_death", 0);
    ham_condition_t *c_hb = ham_condition(ehdl, CONDHBEATMISSEDHIGH, "on_hb_missed_high", 0);

    if (c_death != NULL) {
        if (escalate_next) {
            ham_action_log(c_death, "log_escalate", "Restart budget exhausted; escalating to safe fallback", 1, 1, 0);
            ham_action_execute(c_death, "exec_fallback", fallback_cmd, 0);
            ham_action_waitfor(c_death, "wait_fallback_dev", g_mount_path, 5000, 0);
            if (g_notify_pid > 0 && g_notify_chid >= 0) {
                ham_action_notify_pulse(c_death, "pulse_escalated", 0, g_notify_pid, g_notify_chid, AEGIS_PULSE_ESCALATED, (int)g_generation, 0);
            }
        } else {
            ham_action_log(c_death, "log_restart", "CONDDEATH detected; restarting primary Resource Manager", 1, 1, 0);
            ham_action_t *act = ham_action_restart(c_death, "restart_primary", restart_cmd, 0);
            if (act != NULL) {
                ham_action_fail_execute(act, "fail_exec_fallback", fallback_cmd, 0);
            }
            ham_action_waitfor(c_death, "wait_primary_dev", g_mount_path, 5000, 0);
            if (g_notify_pid > 0 && g_notify_chid >= 0) {
                ham_action_notify_pulse(c_death, "pulse_restarted", 0, g_notify_pid, g_notify_chid, AEGIS_PULSE_RM_DEATH, (int)g_generation, 0);
            }
        }
    }

    if (c_hb != NULL) {
        ham_action_log(c_hb, "log_hb_miss", "CONDHBEATMISSEDHIGH detected; terminating frozen Resource Manager via SIGKILL", 1, 1, 0);
        /* A deadlocked process is still alive: HAM sends SIGKILL so CONDDEATH triggers clean restart/escalation */
        ham_action_notify_signal(c_hb, "kill_frozen_rm", 0, getpid(), SIGKILL, 0, 0, 0);
        if (g_notify_pid > 0 && g_notify_chid >= 0) {
            ham_action_notify_pulse(c_hb, "pulse_hb_miss", 0, g_notify_pid, g_notify_chid, AEGIS_PULSE_HB_MISSED, (int)g_generation, 0);
        }
    }

    ham_entity_condition_state(ehdl, escalate_next ? AEGIS_HSTATE_DEGRADED : AEGIS_HSTATE_HEALTHY, 0);
    append_event("ham_attached", escalate_next ? "armed_for_escalation" : "armed_for_restart");
    return 0;
}

int main(int argc, char **argv) {
    int opt;
    while ((opt = getopt(argc, argv, "p:e:i:l:h:m:f:N:C:U")) != -1) {
        switch (opt) {
            case 'p':
                snprintf(g_mount_path, sizeof(g_mount_path), "%s", optarg);
                break;
            case 'e':
                snprintf(g_entity_name, sizeof(g_entity_name), "%s", optarg);
                break;
            case 'i':
                g_hb_interval_ms = atoi(optarg);
                break;
            case 'l':
                g_low_missed = atoi(optarg);
                break;
            case 'h':
                g_high_missed = atoi(optarg);
                break;
            case 'm':
                g_max_restarts = atoi(optarg);
                break;
            case 'f':
                snprintf(g_fallback_binary, sizeof(g_fallback_binary), "%s", optarg);
                break;
            case 'N':
                g_notify_pid = (pid_t)atoi(optarg);
                break;
            case 'C':
                g_notify_chid = atoi(optarg);
                break;
            case 'U':
                g_enable_ham = 0; /* Unguarded baseline mode */
                break;
            default:
                break;
        }
    }
    if (argc > 0 && argv[0] != NULL && argv[0][0] == '/') {
        snprintf(g_self_binary, sizeof(g_self_binary), "%s", argv[0]);
    }

    signal(SIGTERM, handle_sigterm);
    signal(SIGINT, handle_sigterm);

    g_generation = bump_generation();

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
    iofunc_func_init(_RESMGR_CONNECT_NFUNCS, &connect_funcs, _RESMGR_IO_NFUNCS, &io_funcs);
    io_funcs.read = io_read_handler;
    io_funcs.devctl = io_devctl_handler;
    iofunc_attr_init(&attr, S_IFNAM | 0666, 0, 0);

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
    if (g_enable_ham) {
        pthread_create(&hb_tid, NULL, heartbeat_worker, NULL);
    }

    dispatch_context_t *ctp = dispatch_context_alloc(dpp);
    if (ctp == NULL) {
        perror("dispatch_context_alloc");
        return EXIT_FAILURE;
    }

    while (g_running) {
        ctp = dispatch_block(ctp);
        if (ctp == NULL) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        dispatch_handler(ctp);
    }

    if (hb_tid != 0) {
        pthread_join(hb_tid, NULL);
    }
    resmgr_detach(dpp, resmgr_id, 0);
    return EXIT_SUCCESS;
}
