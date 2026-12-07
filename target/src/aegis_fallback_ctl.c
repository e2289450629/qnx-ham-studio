/*
 * QNX-HAM Studio — Safe-Mode Fallback Resource Manager (QNX OS 8.0)
 *
 * Launched automatically by HAM via ham_action_execute() when the primary
 * telemetry Resource Manager exhausts its bounded restart budget. Attaches the
 * exact same /dev/aegis/telemetry path and serves deterministic SAFE_FALLBACK
 * zero-output frames so HA clients fail over without crashing.
 *
 * Copyright 2026 Xuliu Tang (Apache-2.0)
 */
#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/iofunc.h>
#include <sys/dispatch.h>
#include <time.h>
#include <unistd.h>

#include "aegis_proto.h"

static volatile sig_atomic_t g_running = 1;
static volatile uint32_t g_seq = 0;
static char g_mount_path[256] = AEGIS_DEFAULT_MOUNT;

static void append_event(const char *event, const char *detail) {
    FILE *fp = fopen(AEGIS_EVENT_LOG, "a");
    if (fp == NULL) {
        return;
    }
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    fprintf(
        fp,
        "{\"ts_s\":%ld,\"component\":\"aegis_fallback_ctl\",\"pid\":%d,\"gen\":0,\"event\":\"%s\",\"detail\":\"%s\"}\n",
        (long)ts.tv_sec,
        (int)getpid(),
        event,
        detail ? detail : ""
    );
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
}

static int io_read_handler(resmgr_context_t *ctp, io_read_t *msg, RESMGR_OCB_T *ocb) {
    iofunc_ocb_t *iocb = (iofunc_ocb_t *)ocb;
    int status = iofunc_read_verify(ctp, msg, iocb, NULL);
    if (status != EOK) {
        return status;
    }
    aegis_telemetry_frame_t frame;
    fill_safe_frame(&frame);
    char text[256];
    int len = snprintf(
        text,
        sizeof(text),
        "{\"magic\":%u,\"seq\":%u,\"pid\":%d,\"gen\":%u,\"mode\":\"SAFE_FALLBACK\",\"sensor_milli\":0,\"hb\":0}\n",
        (unsigned)frame.magic,
        (unsigned)frame.seq,
        (int)frame.server_pid,
        (unsigned)frame.generation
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

static int io_devctl_handler(resmgr_context_t *ctp, io_devctl_t *msg, RESMGR_OCB_T *ocb) {
    iofunc_ocb_t *iocb = (iofunc_ocb_t *)ocb;
    int status = iofunc_devctl_default(ctp, msg, iocb);
    if (status != _RESMGR_DEFAULT) {
        return status;
    }
    if (msg->i.dcmd == DCMD_AEGIS_GET_FRAME) {
        aegis_telemetry_frame_t *out = (aegis_telemetry_frame_t *)_DEVCTL_DATA(msg->o);
        fill_safe_frame(out);
        memset(&msg->o, 0, sizeof(msg->o));
        msg->o.ret_val = 0;
        msg->o.nbytes = sizeof(*out);
        return _RESMGR_PTR(ctp, &msg->o, sizeof(msg->o) + sizeof(*out));
    }
    return ENOTTY;
}

int main(int argc, char **argv) {
    int opt;
    while ((opt = getopt(argc, argv, "p:")) != -1) {
        if (opt == 'p') {
            snprintf(g_mount_path, sizeof(g_mount_path), "%s", optarg);
        }
    }

    signal(SIGTERM, handle_sigterm);
    signal(SIGINT, handle_sigterm);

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

    int id = resmgr_attach(dpp, &rattr, g_mount_path, _FTYPE_ANY, 0, &connect_funcs, &io_funcs, &attr);
    if (id == -1) {
        perror("resmgr_attach");
        return EXIT_FAILURE;
    }

    append_event("fallback_active", "HAM escalated to safe-mode fallback Resource Manager");

    dispatch_context_t *ctp = dispatch_context_alloc(dpp);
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
    resmgr_detach(dpp, id, 0);
    return EXIT_SUCCESS;
}
