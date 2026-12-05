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
