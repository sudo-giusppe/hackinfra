// Minimal init for the Firecracker spike.
// Runs as PID 1, mounts pseudo-filesystems and serves a vsock command loop.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/vm_sockets.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/types.h>
#include <unistd.h>

#define VSOCK_PORT 1234
#define INFERENCE_PORT 5000
#define LINE_MAX_LEN 2048
#define EVIDENCE_DEV "/dev/vdb"
#define EVIDENCE_MNT "/evidence"

static void say(const char *msg) {
    write(STDOUT_FILENO, msg, strlen(msg));
}

static void mount_quiet(const char *src, const char *target, const char *fstype) {
    mkdir(target, 0755);
    if (mount(src, target, fstype, 0, NULL) != 0 && errno != EBUSY) {
        // Best effort: devtmpfs may already be mounted by the kernel.
    }
}

static void setup_system(void) {
    mount_quiet("devtmpfs", "/dev", "devtmpfs");
    mount_quiet("proc", "/proc", "proc");
    mount_quiet("sysfs", "/sys", "sysfs");
    mount_quiet("tmpfs", "/workspace", "tmpfs");
    mkdir("/tmp", 01777);

    int console = open("/dev/console", O_RDWR);
    if (console >= 0) {
        dup2(console, STDIN_FILENO);
        dup2(console, STDOUT_FILENO);
        dup2(console, STDERR_FILENO);
        if (console > STDERR_FILENO) {
            close(console);
        }
    }
}

static int listen_vsock(void) {
    for (int attempt = 0; attempt < 200; attempt++) {
        int fd = socket(AF_VSOCK, SOCK_STREAM, 0);
        if (fd < 0) {
            usleep(50000);
            continue;
        }
        struct sockaddr_vm addr;
        memset(&addr, 0, sizeof(addr));
        addr.svm_family = AF_VSOCK;
        addr.svm_cid = VMADDR_CID_ANY;
        addr.svm_port = VSOCK_PORT;
        if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0 &&
            listen(fd, 8) == 0) {
            return fd;
        }
        close(fd);
        usleep(50000);
    }
    return -1;
}

static void egress_test(const char *ip, const char *port, char *out, size_t out_len) {
    struct sockaddr_in target;
    memset(&target, 0, sizeof(target));
    target.sin_family = AF_INET;
    target.sin_port = htons((uint16_t)atoi(port));
    if (ip == NULL || port == NULL || inet_pton(AF_INET, ip, &target.sin_addr) != 1) {
        snprintf(out, out_len, "error:ip");
        return;
    }

    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        snprintf(out, out_len, "error:socket");
        return;
    }
    int flags = fcntl(fd, F_GETFL, 0);
    fcntl(fd, F_SETFL, flags | O_NONBLOCK);

    int rc = connect(fd, (struct sockaddr *)&target, sizeof(target));
    if (rc == 0) {
        snprintf(out, out_len, "open");
        close(fd);
        return;
    }
    if (errno != EINPROGRESS) {
        snprintf(out, out_len, "blocked:%s", strerror(errno));
        close(fd);
        return;
    }

    struct pollfd pfd = {.fd = fd, .events = POLLOUT, .revents = 0};
    if (poll(&pfd, 1, 800) <= 0) {
        snprintf(out, out_len, "blocked:timeout");
        close(fd);
        return;
    }

    int err = 0;
    socklen_t err_len = sizeof(err);
    getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &err_len);
    if (err == 0) {
        snprintf(out, out_len, "open");
    } else if (err == ECONNREFUSED) {
        snprintf(out, out_len, "refused");
    } else {
        snprintf(out, out_len, "blocked:%s", strerror(err));
    }
    close(fd);
}

// Returns line length, 0 on EOF, -1 on error.
static ssize_t read_line(int fd, char *buf, size_t cap) {
    size_t used = 0;
    while (used + 1 < cap) {
        char c;
        ssize_t n = read(fd, &c, 1);
        if (n == 0) {
            break;
        }
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (c == '\n') {
            break;
        }
        buf[used++] = c;
    }
    buf[used] = '\0';
    return (ssize_t)used;
}

static void vsock_infer(const char *prompt, char *out, size_t out_len) {
    int fd = socket(AF_VSOCK, SOCK_STREAM, 0);
    if (fd < 0) {
        snprintf(out, out_len, "error:socket:%s", strerror(errno));
        return;
    }

    struct timeval tv = {.tv_sec = 30, .tv_usec = 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    struct sockaddr_vm addr;
    memset(&addr, 0, sizeof(addr));
    addr.svm_family = AF_VSOCK;
    addr.svm_cid = VMADDR_CID_HOST;
    addr.svm_port = INFERENCE_PORT;

    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        snprintf(out, out_len, "error:connect:%s", strerror(errno));
        close(fd);
        return;
    }

    size_t len = strlen(prompt);
    if (write(fd, prompt, len) != (ssize_t)len || write(fd, "\n", 1) != 1) {
        snprintf(out, out_len, "error:write:%s", strerror(errno));
        close(fd);
        return;
    }

    if (read_line(fd, out, out_len) <= 0) {
        snprintf(out, out_len, "error:read");
    }
    close(fd);
}

static int write_file(const char *dir, const char *name, const char *data,
                      size_t len, mode_t mode) {
    char path[256];
    if (snprintf(path, sizeof(path), "%s/%s", dir, name) >= (int)sizeof(path)) {
        return -1;
    }
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, mode);
    if (fd < 0) {
        return -1;
    }
    size_t done = 0;
    while (done < len) {
        ssize_t n = write(fd, data + done, len - done);
        if (n <= 0) {
            if (n < 0 && errno == EINTR) {
                continue;
            }
            close(fd);
            return -1;
        }
        done += (size_t)n;
    }
    if (fsync(fd) != 0) {
        close(fd);
        return -1;
    }
    close(fd);
    return 0;
}

static int wait_device(const char *path, int timeout_ms) {
    for (int waited = 0; waited < timeout_ms; waited += 50) {
        if (access(path, F_OK) == 0) {
            return 0;
        }
        usleep(50000);
    }
    return -1;
}

static int evidence_mounted;

static int mount_evidence(char *out, size_t out_len) {
    if (evidence_mounted) {
        return 0;
    }
    if (wait_device(EVIDENCE_DEV, 5000) != 0) {
        snprintf(out, out_len, "error:no-evidence-device");
        return -1;
    }
    mkdir(EVIDENCE_MNT, 0755);
    if (mount(EVIDENCE_DEV, EVIDENCE_MNT, "ext4", MS_NOATIME, "") != 0) {
        if (errno == EBUSY) {
            evidence_mounted = 1;
            return 0;
        }
        snprintf(out, out_len, "error:mount:%s", strerror(errno));
        return -1;
    }
    evidence_mounted = 1;
    return 0;
}

static int unmount_evidence(char *out, size_t out_len) {
    if (!evidence_mounted) {
        return 0;
    }
    sync();
    if (umount2(EVIDENCE_MNT, 0) != 0) {
        snprintf(out, out_len, "error:umount:%s", strerror(errno));
        return -1;
    }
    evidence_mounted = 0;
    return 0;
}

static int safe_id(const char *id) {
    size_t len = strlen(id);
    if (len == 0 || len > 64) {
        return 0;
    }
    for (size_t i = 0; i < len; i++) {
        char c = id[i];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.')) {
            return 0;
        }
    }
    return 1;
}

static void run_task(const char *id, char *out, size_t out_len) {
    if (!safe_id(id)) {
        snprintf(out, out_len, "error:bad-id");
        return;
    }
    if (mount_evidence(out, out_len) != 0) {
        return;
    }

    char report[1024];
    int report_len = snprintf(
        report, sizeof(report),
        "{\n"
        "  \"investigation_id\": \"%s\",\n"
        "  \"simulated\": true,\n"
        "  \"confirmed\": true,\n"
        "  \"impact\": \"simulated auth bypass on /admin\",\n"
        "  \"proposed_fix\": {\n"
        "    \"summary\": \"enforce session validation on /admin and rotate exposed key\",\n"
        "    \"artifacts\": [\"patch.diff\", \"verify.sh\"]\n"
        "  }\n"
        "}\n",
        id);

    static const char patch[] =
        "--- a/admin/handler\n"
        "+++ b/admin/handler\n"
        "@@ -1,3 +1,3 @@\n"
        "-if (!session_valid(req)) { allow(); }\n"
        "+if (!session_valid(req)) { deny(); }\n";

    static const char verify[] =
        "#!/bin/sh\n"
        "set -eu\n"
        "grep -q 'deny();' patch.diff\n"
        "echo 'verify: ok'\n";

    char transcript[1024];
    int transcript_len = snprintf(
        transcript, sizeof(transcript),
        "task=%s\n"
        "step=inspect target\n"
        "step=exploit simulated auth bypass\n"
        "step=write patch.diff\n"
        "step=verify patch.diff\n"
        "result=ok\n",
        id);

    size_t total = 0;
    if (report_len <= 0 || transcript_len <= 0 ||
        write_file(EVIDENCE_MNT, "report.json", report, (size_t)report_len, 0644) != 0 ||
        write_file(EVIDENCE_MNT, "patch.diff", patch, sizeof(patch) - 1, 0644) != 0 ||
        write_file(EVIDENCE_MNT, "verify.sh", verify, sizeof(verify) - 1, 0755) != 0 ||
        write_file(EVIDENCE_MNT, "transcript.log", transcript,
                   (size_t)transcript_len, 0644) != 0) {
        snprintf(out, out_len, "error:evidence-write:%s", strerror(errno));
        return;
    }
    total = (size_t)report_len + (sizeof(patch) - 1) + (sizeof(verify) - 1) +
            (size_t)transcript_len;

    if (unmount_evidence(out, out_len) != 0) {
        return;
    }
    snprintf(out, out_len, "task-ok files=4 bytes=%zu", total);
}

static int connect_target(const char *ip, int port) {
    struct sockaddr_in target;
    memset(&target, 0, sizeof(target));
    target.sin_family = AF_INET;
    target.sin_port = htons((uint16_t)port);
    if (inet_pton(AF_INET, ip, &target.sin_addr) != 1) {
        return -1;
    }
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        return -1;
    }
    int flags = fcntl(fd, F_GETFL, 0);
    fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    int rc = connect(fd, (struct sockaddr *)&target, sizeof(target));
    if (rc != 0 && errno == EINPROGRESS) {
        struct pollfd pfd = {.fd = fd, .events = POLLOUT, .revents = 0};
        if (poll(&pfd, 1, 800) <= 0) {
            close(fd);
            return -1;
        }
        int err = 0;
        socklen_t err_len = sizeof(err);
        getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &err_len);
        if (err != 0) {
            close(fd);
            return -1;
        }
    } else if (rc != 0) {
        close(fd);
        return -1;
    }
    fcntl(fd, F_SETFL, flags);
    return fd;
}

static int http_marker_probe(const char *ip, int port, const char *path, const char *marker) {
    int fd = connect_target(ip, port);
    if (fd < 0) {
        return 0;
    }
    struct timeval tv = {.tv_sec = 2, .tv_usec = 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    char request[512];
    int len = snprintf(request, sizeof(request),
                       "GET %s HTTP/1.0\r\nHost: %s\r\nConnection: close\r\n\r\n",
                       path, ip);
    if (len <= 0 || write(fd, request, (size_t)len) != len) {
        close(fd);
        return 0;
    }

    char response[8192];
    size_t used = 0;
    int found = 0;
    for (;;) {
        if (used + 1 >= sizeof(response)) {
            break;
        }
        ssize_t n = read(fd, response + used, sizeof(response) - used - 1);
        if (n <= 0) {
            break;
        }
        used += (size_t)n;
        response[used] = '\0';
        if (strstr(response, marker) != NULL) {
            found = 1;
            break;
        }
    }
    close(fd);
    return found;
}

static void json_escape(const char *input, char *out, size_t out_len) {
    size_t used = 0;
    for (size_t i = 0; input[i] != '\0' && used + 2 < out_len; i++) {
        unsigned char c = (unsigned char)input[i];
        if (c == '"' || c == '\\') {
            out[used++] = '\\';
            out[used++] = (char)c;
        } else if (c < 0x20) {
            if (used + 6 >= out_len) {
                break;
            }
            int n = snprintf(out + used, out_len - used, "\\u%04x", c);
            if (n <= 0) {
                break;
            }
            used += (size_t)n;
        } else {
            out[used++] = (char)c;
        }
    }
    out[used] = '\0';
}

static void run_scan(const char *id, const char *host, const char *ports, char *out, size_t out_len) {
    if (!safe_id(id)) {
        snprintf(out, out_len, "error:bad-id");
        return;
    }
    struct in_addr parsed;
    if (inet_pton(AF_INET, host, &parsed) != 1) {
        snprintf(out, out_len, "error:bad-host");
        return;
    }
    if (mount_evidence(out, out_len) != 0) {
        return;
    }

    char ports_copy[256];
    snprintf(ports_copy, sizeof(ports_copy), "%s", ports);
    char findings[8192];
    size_t findings_len = 0;
    findings_len += (size_t)snprintf(findings + findings_len, sizeof(findings) - findings_len, "[");
    int count = 0;
    int first = 1;

    char *save = NULL;
    for (char *token = strtok_r(ports_copy, ",", &save); token != NULL;
         token = strtok_r(NULL, ",", &save)) {
        int port = atoi(token);
        if (port <= 0 || port > 65535) {
            continue;
        }
        int vulnerable = http_marker_probe(host, port, "/admin", "HACKINFRA_VULN");
        if (!vulnerable) {
            vulnerable = http_marker_probe(host, port, "/", "HACKINFRA_VULN");
        }
        if (!vulnerable || count >= 8) {
            continue;
        }
        char title[256];
        snprintf(title, sizeof(title), "Admin sin autenticacion en %s:%d", host, port);
        char escaped[512];
        json_escape(title, escaped, sizeof(escaped));
        int n = snprintf(
            findings + findings_len, sizeof(findings) - findings_len,
            "%s{\"fingerprint\":\"admin-unauthenticated-%d\","
            "\"title\":\"%s\",\"severity\":\"high\",\"cwe\":\"CWE-287\","
            "\"cve\":null,\"port\":%d,\"file_path\":null,"
            "\"impact\":\"Acceso no autenticado a /admin\","
            "\"fix_note\":\"Exigir sesion y autorizacion\","
            "\"validation\":{\"status\":\"not_run\",\"checks\":[]},"
            "\"evidence\":\"marker=HACKINFRA_VULN path=/admin\"}",
            first ? "" : ",", port, escaped, port);
        if (n <= 0 || (size_t)n >= sizeof(findings) - findings_len) {
            break;
        }
        findings_len += (size_t)n;
        first = 0;
        count++;
    }
    findings_len += (size_t)snprintf(findings + findings_len, sizeof(findings) - findings_len, "]");

    char report[1024];
    int report_len = snprintf(
        report, sizeof(report),
        "{\n"
        "  \"kind\": \"scan\",\n"
        "  \"job_id\": \"%s\",\n"
        "  \"host\": \"%s\",\n"
        "  \"ports\": \"%s\",\n"
        "  \"findings\": %d,\n"
        "  \"simulated\": false\n"
        "}\n",
        id, host, ports, count);

    char transcript[512];
    int transcript_len = snprintf(
        transcript, sizeof(transcript),
        "scan=%s\nhost=%s\nports=%s\nfindings=%d\nresult=ok\n",
        id, host, ports, count);

    size_t total = 0;
    if (report_len <= 0 || transcript_len <= 0 ||
        write_file(EVIDENCE_MNT, "findings.json", findings, findings_len, 0644) != 0 ||
        write_file(EVIDENCE_MNT, "report.json", report, (size_t)report_len, 0644) != 0 ||
        write_file(EVIDENCE_MNT, "scan.log", transcript, (size_t)transcript_len, 0644) != 0) {
        snprintf(out, out_len, "error:evidence-write:%s", strerror(errno));
        return;
    }
    total = findings_len + (size_t)report_len + (size_t)transcript_len;
    if (unmount_evidence(out, out_len) != 0) {
        return;
    }
    snprintf(out, out_len, "scan-ok findings=%d bytes=%zu", count, total);
}

static void handle_command(int fd, const char *line) {
    char out[LINE_MAX_LEN];

    if (strcmp(line, "ping") == 0) {
        snprintf(out, sizeof(out), "pong");
    } else if (strncmp(line, "egress ", 7) == 0) {
        char ip[64] = {0};
        char port[16] = {0};
        if (sscanf(line + 7, "%63s %15s", ip, port) == 2) {
            egress_test(ip, port, out, sizeof(out));
        } else {
            snprintf(out, sizeof(out), "error:usage");
        }
    } else if (strncmp(line, "infer ", 6) == 0) {
        vsock_infer(line + 6, out, sizeof(out));
    } else if (strncmp(line, "task ", 5) == 0) {
        run_task(line + 5, out, sizeof(out));
    } else if (strncmp(line, "scan ", 5) == 0) {
        char id[64] = {0};
        char host[64] = {0};
        char ports[256] = {0};
        if (sscanf(line + 5, "%63s %63s %255s", id, host, ports) == 3) {
            run_scan(id, host, ports, out, sizeof(out));
        } else {
            snprintf(out, sizeof(out), "error:usage");
        }
    } else if (strcmp(line, "poweroff") == 0) {
        snprintf(out, sizeof(out), "bye");
        write(fd, out, strlen(out));
        write(fd, "\n", 1);
        sync();
        reboot(RB_POWER_OFF);
        _exit(0);
    } else {
        snprintf(out, sizeof(out), "error:unknown");
    }

    write(fd, out, strlen(out));
    write(fd, "\n", 1);
}

int main(void) {
    setup_system();
    say("guest-agent: booting\n");

    int listener = listen_vsock();
    if (listener < 0) {
        say("guest-agent: vsock listen failed\n");
        return 1;
    }
    say("guest-agent: ready\n");

    for (;;) {
        int conn = accept(listener, NULL, NULL);
        if (conn < 0) {
            if (errno == EINTR) {
                continue;
            }
            continue;
        }
        char line[LINE_MAX_LEN];
        while (read_line(conn, line, sizeof(line)) > 0) {
            handle_command(conn, line);
        }
        close(conn);
    }
}
