/*
 * QNX-HAM Studio — On-Target QNX OS 8.0 Microkernel Auditor & Chaos Agent
 *
 * Uses native QNX OS 8.0 APIs:
 *   - /proc/<pid>/as + devctl(DCMD_PROC_INFO) for microkernel process inspection
 *   - ConnectServerInfo() syscall for open-FD leak verification
 *   - /proc/ham presence check & HAM Guardian resurrection verification
 *   - Native devctl() fault injection (DCMD_AEGIS_FREEZE_HB, DCMD_AEGIS_TRIGGER_SEGV)
 *   - Hardened TCP JSON-Lines server (:5555) with constant-time auth token (-k /
 *     QNX_HAM_AGENT_TOKEN), socket timeouts, SIGPIPE protection, and one-shot CLI (-c)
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
#include <sys/time.h>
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

static volatile sig_atomic_t g_running = 1;
static char g_auth_token[128] = "";

static void handle_sigterm(int sig) {
    (void)sig;
    g_running = 0;
}

static int consttime_eq(const char *a, const char *b) {
    size_t la = strlen(a);
    size_t lb = strlen(b);
    size_t max_len = la > lb ? la : lb;
    unsigned char diff = (unsigned char)(la ^ lb);
    for (size_t i = 0; i < max_len; ++i) {
        unsigned char ca = i < la ? (unsigned char)a[i] : 0U;
        unsigned char cb = i < lb ? (unsigned char)b[i] : 0U;
        diff |= (unsigned char)(ca ^ cb);
    }
    return diff == 0U;
}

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

static int read_json_object_file(const char *path, char *buf, size_t sz, const char *fallback) {
    FILE *fp = fopen(path, "r");
    if (fp == NULL) {
        snprintf(buf, sz, "%s", fallback);
        return -1;
    }
    size_t n = fread(buf, 1, sz - 1, fp);
    fclose(fp);
    buf[n] = '\0';
    while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r' || buf[n - 1] == ' ')) {
        buf[--n] = '\0';
    }
    /* Guard against truncated or malformed client status files breaking STATUS JSON */
    if (n < 2 || buf[0] != '{' || buf[n - 1] != '}') {
        snprintf(buf, sz, "%s", fallback);
        return -1;
    }
    for (size_t i = 0; i < n; ++i) {
        unsigned char c = (unsigned char)buf[i];
        if (c < 0x20U) {
            snprintf(buf, sz, "%s", fallback);
            return -1;
        }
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
        if (dst->pid == 0 || pid > dst->pid) {
            dst->pid = pid;
            dst->ppid = got_info ? pinfo.parent : 0;
            dst->num_threads = nthreads;
            dst->fd_count = count_open_fds(pid);
        }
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
    read_json_object_file("/tmp/aegis_client_status.json", client_json, sizeof(client_json), "null");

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

    int written = snprintf(
        out,
        out_sz,
        "{\"proc_ham\":%s,\"dev_mounted\":%s,\"auth_enabled\":%s,"
        "\"ham\":{\"count\":%d,\"pid\":%d,\"ppid\":%d,\"threads\":%d,\"fds\":%d},"
        "\"ham_guardian\":{\"count\":%d,\"pid\":%d,\"ppid\":%d,\"threads\":%d,\"fds\":%d},"
        "\"sensor_rm\":{\"count\":%d,\"pid\":%d,\"ppid\":%d,\"threads\":%d,\"fds\":%d},"
        "\"fallback_ctl\":{\"count\":%d,\"pid\":%d,\"ppid\":%d,\"threads\":%d,\"fds\":%d},"
        "\"ctrl_client\":{\"count\":%d,\"pid\":%d,\"ppid\":%d,\"threads\":%d,\"fds\":%d},"
        "\"frame\":%s,\"client_status\":%s}\n",
        proc_ham_present ? "true" : "false",
        dev_present ? "true" : "false",
        g_auth_token[0] != '\0' ? "true" : "false",
        s_ham.count, (int)s_ham.pid, (int)s_ham.ppid, s_ham.num_threads, s_ham.fd_count,
        s_guard.count, (int)s_guard.pid, (int)s_guard.ppid, s_guard.num_threads, s_guard.fd_count,
        s_rm.count, (int)s_rm.pid, (int)s_rm.ppid, s_rm.num_threads, s_rm.fd_count,
        s_fb.count, (int)s_fb.pid, (int)s_fb.ppid, s_fb.num_threads, s_fb.fd_count,
        s_cli.count, (int)s_cli.pid, (int)s_cli.ppid, s_cli.num_threads, s_cli.fd_count,
        frame_json,
        client_json
    );
    if (written < 0 || written >= (int)out_sz) {
        snprintf(out, out_sz, "{\"ok\":false,\"error\":\"status_buffer_overflow\"}\n");
    }
}

static void handle_command(const char *raw_cmd, int from_tcp, char *resp, size_t resp_sz) {
    char buf[256];
    snprintf(buf, sizeof(buf), "%s", raw_cmd ? raw_cmd : "");
    size_t len = strlen(buf);
    while (len > 0 && (buf[len - 1] == '\n' || buf[len - 1] == '\r' || buf[len - 1] == ' ' || buf[len - 1] == '\t')) {
        buf[--len] = '\0';
    }

    const char *cmd = buf;
    int authenticated = !from_tcp;
    if (from_tcp && g_auth_token[0] != '\0') {
        if (strncmp(cmd, "AUTH ", 5) != 0) {
            snprintf(resp, resp_sz, "{\"ok\":false,\"error\":\"unauthorized\"}\n");
            return;
        }
        const char *tok_start = cmd + 5;
        const char *space = strchr(tok_start, ' ');
        if (space == NULL) {
            snprintf(resp, resp_sz, "{\"ok\":false,\"error\":\"unauthorized\"}\n");
            return;
        }
        size_t tok_len = (size_t)(space - tok_start);
        if (tok_len == 0 || tok_len >= sizeof(g_auth_token)) {
            snprintf(resp, resp_sz, "{\"ok\":false,\"error\":\"unauthorized\"}\n");
            return;
        }
        char supplied[128];
        memcpy(supplied, tok_start, tok_len);
        supplied[tok_len] = '\0';
        if (!consttime_eq(supplied, g_auth_token)) {
            snprintf(resp, resp_sz, "{\"ok\":false,\"error\":\"unauthorized\"}\n");
            return;
        }
        authenticated = 1;
        cmd = space + 1;
        while (*cmd == ' ') {
            cmd++;
        }
    }

    if (strcmp(cmd, "STATUS") == 0) {
        build_status_json(resp, resp_sz);
        return;
    }

    /* Mutating chaos commands over TCP strictly require an auth token (-k / QNX_HAM_AGENT_TOKEN) */
    if (from_tcp && !authenticated) {
        snprintf(resp, resp_sz, "{\"ok\":false,\"error\":\"auth_token_required_for_tcp_inject\"}\n");
        return;
    }

    if (strcmp(cmd, "INJECT_SIGKILL") == 0) {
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
    if (strcmp(cmd, "INJECT_SIGSEGV") == 0) {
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
    if (strcmp(cmd, "INJECT_DEADLOCK") == 0) {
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
    if (strcmp(cmd, "INJECT_KILL_HAM") == 0) {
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

static ssize_t recv_line(int cfd, char *buf, size_t max_sz) {
    size_t total = 0;
    while (total + 1 < max_sz) {
        ssize_t n = recv(cfd, buf + total, max_sz - 1 - total, 0);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (n == 0) {
            break;
        }
        total += (size_t)n;
        if (memchr(buf, '\n', total) != NULL) {
            break;
        }
    }
    buf[total] = '\0';
    return (ssize_t)total;
}

static void send_all(int cfd, const char *data, size_t len) {
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = send(cfd, data + sent, len - sent, 0);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        if (n == 0) {
            break;
        }
        sent += (size_t)n;
    }
}

static int serve_tcp(const char *bind_ip, int port) {
    signal(SIGPIPE, SIG_IGN);

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = handle_sigterm;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGINT, &sa, NULL);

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
    if (bind_ip == NULL || strcmp(bind_ip, "0.0.0.0") == 0) {
        addr.sin_addr.s_addr = htonl(INADDR_ANY);
    } else if (inet_pton(AF_INET, bind_ip, &addr.sin_addr) != 1) {
        fprintf(stderr, "ham_studio_agent: invalid bind address '%s'\n", bind_ip);
        close(sfd);
        return EXIT_FAILURE;
    }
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
    fprintf(
        stdout,
        "{\"event\":\"agent_listening\",\"bind\":\"%s\",\"port\":%d,\"pid\":%d,\"auth_enabled\":%s}\n",
        bind_ip ? bind_ip : "0.0.0.0",
        port,
        (int)getpid(),
        g_auth_token[0] != '\0' ? "true" : "false"
    );
    fflush(stdout);

    while (g_running) {
        int cfd = accept(sfd, NULL, NULL);
        if (cfd < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        /* Bound client I/O so stalled TCP connections cannot DoS the agent */
        struct timeval tv;
        tv.tv_sec = 3;
        tv.tv_usec = 0;
        setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        setsockopt(cfd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

        char req[256];
        ssize_t n = recv_line(cfd, req, sizeof(req));
        if (n > 0) {
            char resp[2048];
            handle_command(req, 1, resp, sizeof(resp));
            send_all(cfd, resp, strlen(resp));
        }
        close(cfd);
    }
    close(sfd);
    return EXIT_SUCCESS;
}

static int set_auth_token(const char *tok) {
    if (tok == NULL || tok[0] == '\0') {
        return 0;
    }
    size_t len = strlen(tok);
    if (len >= sizeof(g_auth_token)) {
        fprintf(stderr, "ham_studio_agent: auth token exceeds maximum length (%zu bytes)\n", sizeof(g_auth_token) - 1);
        return -1;
    }
    for (size_t i = 0; i < len; ++i) {
        if (isspace((unsigned char)tok[i]) || (unsigned char)tok[i] < 0x21U || (unsigned char)tok[i] > 0x7EU) {
            fprintf(stderr, "ham_studio_agent: auth token must be printable ASCII without whitespace\n");
            return -1;
        }
    }
    memcpy(g_auth_token, tok, len + 1);
    return 0;
}

int main(int argc, char **argv) {
    int port = 5555;
    const char *bind_ip = "0.0.0.0";
    const char *oneshot = NULL;

    const char *env_tok = getenv("QNX_HAM_AGENT_TOKEN");
    if (env_tok != NULL && env_tok[0] != '\0') {
        if (set_auth_token(env_tok) != 0) {
            return EXIT_FAILURE;
        }
    }

    int opt;
    while ((opt = getopt(argc, argv, "p:b:k:c:")) != -1) {
        if (opt == 'p') {
            char *end = NULL;
            long v = strtol(optarg, &end, 10);
            if (end != optarg && *end == '\0' && v >= 1 && v <= 65535) {
                port = (int)v;
            } else {
                fprintf(stderr, "ham_studio_agent: invalid port '%s'\n", optarg);
                return EXIT_FAILURE;
            }
        } else if (opt == 'b') {
            bind_ip = optarg;
        } else if (opt == 'k') {
            if (set_auth_token(optarg) != 0) {
                return EXIT_FAILURE;
            }
        } else if (opt == 'c') {
            oneshot = optarg;
        }
    }

    if (oneshot != NULL) {
        char resp[2048];
        handle_command(oneshot, 0, resp, sizeof(resp));
        fputs(resp, stdout);
        return EXIT_SUCCESS;
    }
    return serve_tcp(bind_ip, port);
}
