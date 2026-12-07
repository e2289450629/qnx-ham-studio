/*
 * QNX-HAM Studio — On-Target QNX OS 8.0 Microkernel Auditor & Chaos Agent
 *
 * Uses native QNX OS 8.0 APIs:
 *   - /proc/<pid>/as + devctl(DCMD_PROC_INFO) for microkernel process inspection
 *   - /proc/<pid>/fd directory scan for FD leak verification
 *   - /proc/ham presence check & HAM Guardian resurrection verification
 *   - Native devctl() fault injection (DCMD_AEGIS_FREEZE_HB, DCMD_AEGIS_TRIGGER_SEGV)
 *   - TCP JSON-Lines server (:5555) + one-shot CLI mode for serial / CI automation
 *
 * Copyright 2026 Xuliu Tang (Apache-2.0)
 */
#include <arpa/inet.h>
#include <ctype.h>
#include <devctl.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <ha/ham.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/neutrino.h>
#include <sys/procfs.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#include "aegis_proto.h"

typedef struct proc_snap {
    int   count;
    pid_t pid;
    pid_t ppid;
    int   num_threads;
    int   fd_count;
} proc_snap_t;

static int count_open_fds(pid_t pid) {
    /* Use native QNX microkernel ConnectServerInfo() syscall to count open FDs (non-side-channel coids) */
    struct _server_info sinfo;
    int coid = 0;
    int count = 0;
    while ((coid = ConnectServerInfo(pid, coid, &sinfo)) != -1) {
        if ((coid & _NTO_SIDE_CHANNEL) != 0) {
            break;
        }
        count++;
        coid++;
        if (count > 1024) {
            break;
        }
    }
    return count;
}

static int read_proc_exename(pid_t pid, char *out, size_t out_sz) {
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/exefile", (int)pid);
    int fd = open(path, O_RDONLY);
    if (fd < 0) {
        return -1;
    }
    ssize_t n = read(fd, out, out_sz - 1);
    close(fd);
    if (n <= 0) {
        return -1;
    }
    out[n] = '\0';
    while (n > 0 && (out[n - 1] == '\n' || out[n - 1] == '\r' || out[n - 1] == '\0')) {
        out[--n] = '\0';
    }
    return 0;
}

static void inspect_proc_by_basename(const char *target_base, proc_snap_t *snap) {
    memset(snap, 0, sizeof(*snap));
    DIR *proc_dir = opendir("/proc");
    if (proc_dir == NULL) {
        return;
    }
    struct dirent *de;
    while ((de = readdir(proc_dir)) != NULL) {
        if (!isdigit((unsigned char)de->d_name[0])) {
            continue;
        }
        pid_t pid = (pid_t)atoi(de->d_name);
        if (pid <= 1) {
            continue;
        }
        char exe[256];
        if (read_proc_exename(pid, exe, sizeof(exe)) != 0) {
            continue;
        }
        const char *base = strrchr(exe, '/');
        base = (base != NULL) ? (base + 1) : exe;
        if (strcmp(base, target_base) != 0) {
            continue;
        }

        /* Query microkernel procfs metadata via DCMD_PROC_INFO */
        char as_path[64];
        snprintf(as_path, sizeof(as_path), "/proc/%d/as", (int)pid);
        int as_fd = open(as_path, O_RDONLY);
        procfs_info pinfo;
        memset(&pinfo, 0, sizeof(pinfo));
        int got_info = 0;
        if (as_fd >= 0) {
            if (devctl(as_fd, DCMD_PROC_INFO, &pinfo, sizeof(pinfo), NULL) == EOK) {
                got_info = 1;
            }
            close(as_fd);
        }

        snap->count++;
        if (snap->pid == 0 || pid > snap->pid) {
            snap->pid = pid;
            snap->ppid = got_info ? pinfo.parent : 0;
            snap->num_threads = got_info ? (int)pinfo.num_threads : 0;
            snap->fd_count = count_open_fds(pid);
        }
    }
    closedir(proc_dir);
}

static int read_file_compact(const char *path, char *buf, size_t sz, const char *fallback) {
    FILE *fp = fopen(path, "r");
    if (fp == NULL) {
        snprintf(buf, sz, "%s", fallback);
        return -1;
    }
    size_t n = fread(buf, 1, sz - 1, fp);
    fclose(fp);
    buf[n] = '\0';
    while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r')) {
        buf[--n] = '\0';
    }
    if (n == 0) {
        snprintf(buf, sz, "%s", fallback);
        return -1;
    }
    return 0;
}

static void inspect_ham_pair(proc_snap_t *daemon_snap, proc_snap_t *guardian_snap) {
    memset(daemon_snap, 0, sizeof(*daemon_snap));
    memset(guardian_snap, 0, sizeof(*guardian_snap));
    DIR *proc_dir = opendir("/proc");
    if (proc_dir == NULL) {
        return;
    }
    struct dirent *de;
    while ((de = readdir(proc_dir)) != NULL) {
        if (!isdigit((unsigned char)de->d_name[0])) {
            continue;
        }
        pid_t pid = (pid_t)atoi(de->d_name);
        if (pid <= 1) {
            continue;
        }
        char exe[256];
        if (read_proc_exename(pid, exe, sizeof(exe)) != 0) {
            continue;
        }
        const char *base = strrchr(exe, '/');
        base = (base != NULL) ? (base + 1) : exe;
        if (strcmp(base, "ham") != 0) {
            continue;
        }
        char as_path[64];
        snprintf(as_path, sizeof(as_path), "/proc/%d/as", (int)pid);
        int as_fd = open(as_path, O_RDONLY);
        procfs_info pinfo;
        memset(&pinfo, 0, sizeof(pinfo));
        int got_info = 0;
        if (as_fd >= 0) {
            if (devctl(as_fd, DCMD_PROC_INFO, &pinfo, sizeof(pinfo), NULL) == EOK) {
                got_info = 1;
            }
            close(as_fd);
        }
        int nthreads = got_info ? (int)pinfo.num_threads : 0;
        proc_snap_t *dst = (nthreads > 1) ? daemon_snap : guardian_snap;
        dst->count++;
        dst->pid = pid;
        dst->ppid = got_info ? pinfo.parent : 0;
        dst->num_threads = nthreads;
        dst->fd_count = count_open_fds(pid);
    }
    closedir(proc_dir);
}

static void build_status_json(char *out, size_t out_sz) {
    proc_snap_t s_ham, s_guard, s_rm, s_fb, s_cli;
    inspect_ham_pair(&s_ham, &s_guard);
    inspect_proc_by_basename("aegis_sensor_rm", &s_rm);
    inspect_proc_by_basename("aegis_fallback_ctl", &s_fb);
    inspect_proc_by_basename("aegis_ctrl_client", &s_cli);

    int proc_ham_present = (access("/proc/ham", F_OK) == 0) ? 1 : 0;
    int dev_present = (access(AEGIS_DEFAULT_MOUNT, F_OK) == 0) ? 1 : 0;

    aegis_telemetry_frame_t frame;
    memset(&frame, 0, sizeof(frame));
    int got_frame = 0;
    int tfd = open(AEGIS_DEFAULT_MOUNT, O_RDONLY);
    if (tfd >= 0) {
        if (devctl(tfd, DCMD_AEGIS_GET_FRAME, &frame, sizeof(frame), NULL) == EOK &&
            frame.magic == AEGIS_FRAME_MAGIC) {
            got_frame = 1;
        }
        close(tfd);
    }

    char client_json[512];
    read_file_compact("/tmp/aegis_client_status.json", client_json, sizeof(client_json), "null");

    char frame_json[256];
    if (got_frame) {
        snprintf(
            frame_json,
            sizeof(frame_json),
            "{\"seq\":%u,\"pid\":%d,\"gen\":%u,\"mode\":\"%s\",\"sensor_milli\":%d,\"hb\":%u}",
            (unsigned)frame.seq,
            (int)frame.server_pid,
            (unsigned)frame.generation,
            frame.mode == AEGIS_MODE_SAFE_FALLBACK ? "SAFE_FALLBACK" : "PRIMARY",
            (int)frame.sensor_milli,
            (unsigned)frame.hb_count
        );
    } else {
        snprintf(frame_json, sizeof(frame_json), "null");
    }

    snprintf(
        out,
        out_sz,
        "{\"proc_ham\":%s,\"dev_mounted\":%s,"
        "\"ham\":{\"count\":%d,\"pid\":%d,\"ppid\":%d,\"threads\":%d,\"fds\":%d},"
        "\"ham_guardian\":{\"count\":%d,\"pid\":%d,\"ppid\":%d,\"threads\":%d,\"fds\":%d},"
        "\"sensor_rm\":{\"count\":%d,\"pid\":%d,\"ppid\":%d,\"threads\":%d,\"fds\":%d},"
        "\"fallback_ctl\":{\"count\":%d,\"pid\":%d,\"ppid\":%d,\"threads\":%d,\"fds\":%d},"
        "\"ctrl_client\":{\"count\":%d,\"pid\":%d,\"ppid\":%d,\"threads\":%d,\"fds\":%d},"
        "\"frame\":%s,\"client_status\":%s}\n",
        proc_ham_present ? "true" : "false",
        dev_present ? "true" : "false",
        s_ham.count, (int)s_ham.pid, (int)s_ham.ppid, s_ham.num_threads, s_ham.fd_count,
        s_guard.count, (int)s_guard.pid, (int)s_guard.ppid, s_guard.num_threads, s_guard.fd_count,
        s_rm.count, (int)s_rm.pid, (int)s_rm.ppid, s_rm.num_threads, s_rm.fd_count,
        s_fb.count, (int)s_fb.pid, (int)s_fb.ppid, s_fb.num_threads, s_fb.fd_count,
        s_cli.count, (int)s_cli.pid, (int)s_cli.ppid, s_cli.num_threads, s_cli.fd_count,
        frame_json,
        client_json
    );
}

static void handle_command(const char *cmd, char *resp, size_t resp_sz) {
    if (strncmp(cmd, "STATUS", 6) == 0) {
        build_status_json(resp, resp_sz);
        return;
    }
    if (strncmp(cmd, "INJECT_SIGKILL", 14) == 0) {
        proc_snap_t s;
        inspect_proc_by_basename("aegis_sensor_rm", &s);
        if (s.pid <= 0) {
            snprintf(resp, resp_sz, "{\"ok\":false,\"error\":\"aegis_sensor_rm not running\"}\n");
            return;
        }
        int rc = kill(s.pid, SIGKILL);
        snprintf(resp, resp_sz, "{\"ok\":%s,\"action\":\"SIGKILL\",\"target_pid\":%d}\n", rc == 0 ? "true" : "false", (int)s.pid);
        return;
    }
    if (strncmp(cmd, "INJECT_SIGSEGV", 14) == 0) {
        int fd = open(AEGIS_DEFAULT_MOUNT, O_RDONLY);
        if (fd < 0) {
            snprintf(resp, resp_sz, "{\"ok\":false,\"error\":\"cannot open telemetry device\"}\n");
            return;
        }
        int rc = devctl(fd, DCMD_AEGIS_TRIGGER_SEGV, NULL, 0, NULL);
        close(fd);
        snprintf(resp, resp_sz, "{\"ok\":%s,\"action\":\"SIGSEGV_DEVCTL\",\"rc\":%d}\n", rc == EOK ? "true" : "false", rc);
        return;
    }
    if (strncmp(cmd, "INJECT_DEADLOCK", 15) == 0) {
        int fd = open(AEGIS_DEFAULT_MOUNT, O_RDONLY);
        if (fd < 0) {
            snprintf(resp, resp_sz, "{\"ok\":false,\"error\":\"cannot open telemetry device\"}\n");
            return;
        }
        int rc = devctl(fd, DCMD_AEGIS_FREEZE_HB, NULL, 0, NULL);
        close(fd);
        snprintf(resp, resp_sz, "{\"ok\":%s,\"action\":\"FREEZE_HEARTBEAT\",\"rc\":%d}\n", rc == EOK ? "true" : "false", rc);
        return;
    }
    if (strncmp(cmd, "INJECT_KILL_HAM", 15) == 0) {
        proc_snap_t s_ham, s_guard;
        inspect_ham_pair(&s_ham, &s_guard);
        if (s_ham.pid <= 0) {
            snprintf(resp, resp_sz, "{\"ok\":false,\"error\":\"ham daemon not running\"}\n");
            return;
        }
        int rc = kill(s_ham.pid, SIGKILL);
        snprintf(
            resp,
            resp_sz,
            "{\"ok\":%s,\"action\":\"KILL_HAM\",\"old_ham_pid\":%d,\"guardian_pid\":%d}\n",
            rc == 0 ? "true" : "false",
            (int)s_ham.pid,
            (int)s_guard.pid
        );
        return;
    }
    snprintf(resp, resp_sz, "{\"ok\":false,\"error\":\"unknown_command\"}\n");
}

static int serve_tcp(int port) {
    int sfd = socket(AF_INET, SOCK_STREAM, 0);
    if (sfd < 0) {
        perror("socket");
        return EXIT_FAILURE;
    }
    int optval = 1;
    setsockopt(sfd, SOL_SOCKET, SO_REUSEADDR, &optval, sizeof(optval));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    addr.sin_port = htons((uint16_t)port);

    if (bind(sfd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        perror("bind");
        close(sfd);
        return EXIT_FAILURE;
    }
    if (listen(sfd, 8) < 0) {
        perror("listen");
        close(sfd);
        return EXIT_FAILURE;
    }
    fprintf(stdout, "{\"event\":\"agent_listening\",\"port\":%d,\"pid\":%d}\n", port, (int)getpid());
    fflush(stdout);

    for (;;) {
        int cfd = accept(sfd, NULL, NULL);
        if (cfd < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        char req[256];
        ssize_t n = recv(cfd, req, sizeof(req) - 1, 0);
        if (n > 0) {
            req[n] = '\0';
            char resp[2048];
            handle_command(req, resp, sizeof(resp));
            send(cfd, resp, strlen(resp), 0);
        }
        close(cfd);
    }
    close(sfd);
    return EXIT_SUCCESS;
}

int main(int argc, char **argv) {
    int port = 5555;
    const char *oneshot = NULL;
    int opt;
    while ((opt = getopt(argc, argv, "p:c:")) != -1) {
        if (opt == 'p') {
            port = atoi(optarg);
        } else if (opt == 'c') {
            oneshot = optarg;
        }
    }

    if (oneshot != NULL) {
        char resp[2048];
        handle_command(oneshot, resp, sizeof(resp));
        fputs(resp, stdout);
        return EXIT_SUCCESS;
    }
    return serve_tcp(port);
}
