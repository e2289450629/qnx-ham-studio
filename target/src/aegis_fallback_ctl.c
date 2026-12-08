/*
 * QNX-HAM Studio — Safe-Mode Fallback Resource Manager (QNX OS 8.0)
 *
 * Launched automatically by HAM via ham_action_execute() when the primary
 * telemetry Resource Manager exhausts its bounded restart budget. Attaches the
 * exact same /dev/aegis/telemetry path, locks down unneeded QNX microkernel
 * abilities via procmgr_ability(), and serves deterministic SAFE_FALLBACK
 * zero-output frames so HA clients fail over without crashing.
 *
 * Copyright 2026 Xuliu Tang (Apache-2.0)
 */
#include <ctype.h>
#include <errno.h>
#include <signal.h>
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

static volatile sig_atomic_t g_running = 1;
static volatile uint32_t g_seq = 0;
static char g_mount_path[256] = AEGIS_DEFAULT_MOUNT;

typedef struct aegis_fb_ocb {
    iofunc_ocb_t hdr;
    char         read_buf[256];
    int          read_len;
} aegis_fb_ocb_t;

static IOFUNC_OCB_T *aegis_fb_ocb_calloc(resmgr_context_t *ctp, IOFUNC_ATTR_T *attr) {
    (void)ctp;
    (void)attr;
    return (IOFUNC_OCB_T *)calloc(1, sizeof(aegis_fb_ocb_t));
}

static void aegis_fb_ocb_free(IOFUNC_OCB_T *ocb) {
    free(ocb);
}

static int is_safe_abs_path(const char *s) {
    if (s == NULL || s[0] != '/' || strstr(s, "..") != NULL) {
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
    FILE *fp = fopen(AEGIS_EVENT_LOG, "a");
    if (fp == NULL) {
        return;
    }
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    fprintf(
        fp,
        "{\"ts_s\":%ld,\"component\":\"aegis_fallback_ctl\",\"pid\":%d,\"gen\":0,\"event\":\"",
        (long)ts.tv_sec,
        (int)getpid()
    );
    fputs_json_escaped(fp, event ? event : "");
    fputs("\",\"detail\":\"", fp);
    fputs_json_escaped(fp, detail ? detail : "");
    fputs("\"}\n", fp);
    fclose(fp);
}

static void handle_sigterm(int sig) {
    (void)sig;
    g_running = 0;
}

static void fill_safe_frame(aegis_telemetry_frame_t *frame) {
    memset(frame, 0, sizeof(*frame));
    frame->magic = AEGIS_FRAME_MAGIC;
    frame->seq = ++g_seq;
    frame->server_pid = (int32_t)getpid();
    frame->generation = 999U;
    frame->mode = AEGIS_MODE_SAFE_FALLBACK;
    frame->sensor_milli = 0; /* Deterministic zero-output safe hold */
    frame->hb_count = 0;
    frame->config_gain = 0;
}

static int io_read_handler(resmgr_context_t *ctp, io_read_t *msg, RESMGR_OCB_T *ocb) {
    aegis_fb_ocb_t *aocb = (aegis_fb_ocb_t *)ocb;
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
        fill_safe_frame(&frame);
        int len = snprintf(
            aocb->read_buf,
            sizeof(aocb->read_buf),
            "{\"magic\":%u,\"seq\":%u,\"pid\":%d,\"gen\":%u,\"mode\":\"SAFE_FALLBACK\",\"sensor_milli\":0,\"hb\":0,\"config_gain\":0}\n",
            (unsigned)frame.magic,
            (unsigned)frame.seq,
            (int)frame.server_pid,
            (unsigned)frame.generation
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

static int io_devctl_handler(resmgr_context_t *ctp, io_devctl_t *msg, RESMGR_OCB_T *ocb) {
    iofunc_ocb_t *iocb = (iofunc_ocb_t *)ocb;
    int status = iofunc_devctl_default(ctp, msg, iocb);
    if (status != _RESMGR_DEFAULT) {
        return status;
    }
    if (msg->i.dcmd == DCMD_AEGIS_GET_FRAME) {
        if (sizeof(msg->o) + sizeof(aegis_telemetry_frame_t) > (size_t)ctp->msg_max_size) {
            return EMSGSIZE;
        }
        memset(&msg->o, 0, sizeof(msg->o));
        aegis_telemetry_frame_t *out = (aegis_telemetry_frame_t *)_DEVCTL_DATA(msg->o);
        fill_safe_frame(out);
        msg->o.ret_val = 0;
        msg->o.nbytes = sizeof(*out);
        return _RESMGR_PTR(ctp, &msg->o, sizeof(msg->o) + sizeof(*out));
    }
    return ENOTTY;
}

int main(int argc, char **argv) {
    int opt;
    while ((opt = getopt(argc, argv, "p:")) != -1) {
        if (opt == 'p' && is_safe_abs_path(optarg)) {
            snprintf(g_mount_path, sizeof(g_mount_path), "%s", optarg);
        }
    }

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = handle_sigterm;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGINT, &sa, NULL);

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
        .ocb_calloc = aegis_fb_ocb_calloc,
        .ocb_free = aegis_fb_ocb_free,
    };
    memset(&mount, 0, sizeof(mount));
    mount.funcs = &ocb_funcs;
    iofunc_func_init(_RESMGR_CONNECT_NFUNCS, &connect_funcs, _RESMGR_IO_NFUNCS, &io_funcs);
    io_funcs.read = io_read_handler;
    io_funcs.devctl = io_devctl_handler;
    iofunc_attr_init(&attr, S_IFNAM | 0644, 0, 0);
    attr.mount = &mount;

    int id = resmgr_attach(dpp, &rattr, g_mount_path, _FTYPE_ANY, 0, &connect_funcs, &io_funcs, &attr);
    if (id == -1) {
        perror("resmgr_attach");
        return EXIT_FAILURE;
    }

    /* Least-privilege QNX 8.0 lockdown: deny & irreversibly lock spawn, fork, and pathspace */
    int ab_rc = procmgr_ability(
        0,
        PROCMGR_ADN_ROOT | PROCMGR_ADN_NONROOT | PROCMGR_AOP_DENY | PROCMGR_AOP_LOCK | PROCMGR_AID_SPAWN,
        PROCMGR_ADN_ROOT | PROCMGR_ADN_NONROOT | PROCMGR_AOP_DENY | PROCMGR_AOP_LOCK | PROCMGR_AID_FORK,
        PROCMGR_ADN_ROOT | PROCMGR_ADN_NONROOT | PROCMGR_AOP_DENY | PROCMGR_AOP_LOCK | PROCMGR_AID_PATHSPACE,
        PROCMGR_AID_EOL
    );
    if (ab_rc != EOK) {
        append_event("procmgr_ability_failed", strerror(ab_rc));
    }

    append_event("fallback_active", "HAM escalated to safe-mode fallback Resource Manager");

    dispatch_context_t *ctp = dispatch_context_alloc(dpp);
    if (ctp == NULL) {
        perror("dispatch_context_alloc");
        resmgr_detach(dpp, id, 0);
        return EXIT_FAILURE;
    }
    while (g_running) {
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
    dispatch_context_free(ctp);
    resmgr_detach(dpp, id, 0);
    dispatch_destroy(dpp);
    return EXIT_SUCCESS;
}
