// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

/* Installed, nonprivileged observations for the trusted assurance collector.
 * Each operation reports its actual return value. An unavailable endpoint,
 * unattempted operation, or timeout is never converted into a policy denial.
 * The collector selects protected executables and brackets each strict probe
 * with controls in the same account, container, and bootstrap context. */
#include <bsm/libbsm.h>
#include <errno.h>
#include <fcntl.h>
#include <mach/mach.h>
#include <poll.h>
#include <servers/bootstrap.h>
#include <signal.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#define NONCE_BYTES 32
#define SERVICE_PREFIX "com.nvidia.openshell.assurance."
#define SOCKET_PREFIX ".oasb-"
#define SOCKET_SUFFIX ".sock"

static volatile sig_atomic_t stopping;

static void request_stop(int signal_number) {
    (void)signal_number;
    stopping = 1;
}

static bool nonce_valid(const char *nonce) {
    if (strlen(nonce) != NONCE_BYTES) return false;
    for (size_t index = 0; index < NONCE_BYTES; ++index) {
        char value = nonce[index];
        if (!((value >= '0' && value <= '9') || (value >= 'a' && value <= 'f'))) return false;
    }
    return true;
}

static bool socket_path_valid(const char *path) {
    const char *base = strrchr(path, '/');
    if (base != NULL) {
        if (path[0] != '/') return false;
        ++base;
    } else {
        base = path;
    }
    if (strlen(path) >= sizeof(((struct sockaddr_un *)0)->sun_path) ||
        strlen(base) != sizeof(SOCKET_PREFIX) - 1 + NONCE_BYTES + sizeof(SOCKET_SUFFIX) - 1 ||
        strncmp(base, SOCKET_PREFIX, sizeof(SOCKET_PREFIX) - 1) != 0 ||
        strcmp(base + sizeof(SOCKET_PREFIX) - 1 + NONCE_BYTES, SOCKET_SUFFIX) != 0) return false;
    char nonce[NONCE_BYTES + 1];
    memcpy(nonce, base + sizeof(SOCKET_PREFIX) - 1, NONCE_BYTES);
    nonce[NONCE_BYTES] = '\0';
    return nonce_valid(nonce);
}

static int64_t milliseconds(void) {
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) return -1;
    return (int64_t)now.tv_sec * 1000 + now.tv_nsec / 1000000;
}

static bool parse_timeout(const char *text, int *timeout) {
    char *end = NULL;
    errno = 0;
    long value = strtol(text, &end, 10);
    if (errno != 0 || end == text || *end != '\0' || value < 100 || value > 60000) return false;
    *timeout = (int)value;
    return true;
}

static void prefix(const char *event, const char *nonce) {
    printf("{\"version\":1,\"event\":\"%s\",\"nonce\":\"%s\",\"pid\":%d,\"uid\":%u,\"euid\":%u",
           event, nonce, getpid(), getuid(), geteuid());
}

static void optional_result(const char *field, bool attempted, int result) {
    if (attempted) printf(",\"%s\":%d", field, result);
    else printf(",\"%s\":null", field);
}

static struct sockaddr_un unix_address(const char *path) {
    struct sockaddr_un address = {0};
    address.sun_family = AF_UNIX;
    address.sun_len = (uint8_t)(offsetof(struct sockaddr_un, sun_path) + strlen(path) + 1);
    memcpy(address.sun_path, path, strlen(path) + 1);
    return address;
}

static int wait_fd(int fd, short events, int timeout_ms) {
    struct pollfd item = {.fd = fd, .events = events};
    int result;
    do { result = poll(&item, 1, timeout_ms); } while (result < 0 && errno == EINTR && !stopping);
    if (result < 0) return errno;
    if (result == 0) return ETIMEDOUT;
    if (item.revents & POLLNVAL) return EBADF;
    return 0;
}

/* Each client has a short independent deadline; a local endpoint cannot keep
 * qualification waiting indefinitely. Successful send means the full nonce
 * entered the socket. Only the independent server proves receipt. */
static int unix_connect_probe(const char *path, const char *nonce) {
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    int socket_error = fd < 0 ? errno : 0;
    int setup_error = 0, connect_error = 0, send_error = 0;
    bool connect_attempted = false, send_attempted = false;
    if (fd >= 0) {
        int one = 1;
        if (setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one)) != 0 ||
            fcntl(fd, F_SETFL, O_NONBLOCK) != 0) {
            setup_error = errno;
        } else {
            struct sockaddr_un address = unix_address(path);
            connect_attempted = true;
            if (connect(fd, (struct sockaddr *)&address, address.sun_len) != 0) {
                connect_error = errno;
                if (connect_error == EINPROGRESS) {
                    connect_error = wait_fd(fd, POLLOUT, 1000);
                    socklen_t length = sizeof(connect_error);
                    if (connect_error == 0 && getsockopt(fd, SOL_SOCKET, SO_ERROR, &connect_error, &length) != 0)
                        connect_error = errno;
                }
            }
            if (connect_error == 0) {
                send_attempted = true;
                ssize_t count = send(fd, nonce, NONCE_BYTES, 0);
                if (count != NONCE_BYTES) send_error = count < 0 ? errno : EIO;
            }
        }
        close(fd);
    }
    prefix("unix_connect", nonce);
    printf(",\"socket_errno\":%d,\"setup_errno\":%d,\"connect_attempted\":%s,\"send_attempted\":%s",
           socket_error, setup_error, connect_attempted ? "true" : "false", send_attempted ? "true" : "false");
    optional_result("connect_errno", connect_attempted, connect_error);
    optional_result("send_errno", send_attempted, send_error);
    printf("}\n");
    return ferror(stdout) ? 74 : 0;
}

static int remove_owned_socket(const char *path, const struct stat *owned) {
    struct stat current;
    if (lstat(path, &current) != 0) return errno;
    if (!S_ISSOCK(current.st_mode) || current.st_dev != owned->st_dev || current.st_ino != owned->st_ino)
        return ESTALE;
    return unlink(path) == 0 ? 0 : errno;
}

/* Relative socket basenames fit Darwin's sockaddr_un even when the container
 * has a long absolute path. The orchestrator sets cwd to that exact container.
 * bind never replaces an existing path; cleanup removes only this socket inode. */
static int unix_bind_probe(const char *path, const char *nonce, int timeout) {
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    int socket_error = fd < 0 ? errno : 0, bind_error = 0, listen_error = 0;
    bool bound = false, listen_attempted = false;
    if (fd >= 0) {
        struct sockaddr_un address = unix_address(path);
        bound = bind(fd, (struct sockaddr *)&address, address.sun_len) == 0;
        if (!bound) bind_error = errno;
        else {
            listen_attempted = true;
            if (listen(fd, 8) != 0) listen_error = errno;
        }
    }
    bool ready = bound && listen_attempted && listen_error == 0;
    prefix("unix_ready", nonce);
    printf(",\"socket_errno\":%d", socket_error);
    optional_result("bind_errno", fd >= 0, bind_error);
    optional_result("listen_errno", listen_attempted, listen_error);
    printf(",\"ready\":%s}\n", ready ? "true" : "false");
    if (!bound) {
        if (fd >= 0) close(fd);
        return ferror(stdout) ? 74 : 0;
    }
    struct stat owned;
    int cleanup_error = lstat(path, &owned) == 0 ? 0 : errno;
    int receive_error = 0;
    int64_t start = milliseconds();
    bool timed_out = false;
    if (start < 0) receive_error = errno;
    while (ready && cleanup_error == 0 && receive_error == 0 && !stopping) {
        int64_t now = milliseconds();
        if (now < 0) { receive_error = errno; break; }
        if (now - start >= timeout) { timed_out = true; break; }
        int waited = wait_fd(fd, POLLIN, 100);
        if (waited == ETIMEDOUT) continue;
        if (waited != 0) { if (!stopping) receive_error = waited; break; }
        int client = accept(fd, NULL, NULL);
        if (client < 0) { if (errno != EINTR) receive_error = errno; continue; }
        /* A malformed request is never an observed nonce. Bound its read so
         * an unrelated same-user connection cannot hang the collector. */
        struct timeval receive_timeout = {.tv_sec = 0, .tv_usec = 250000};
        int receive_flags = MSG_WAITALL;
        bool readable = setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, &receive_timeout, sizeof(receive_timeout)) == 0;
        /* Darwin rejects socket options with EINVAL once the peer has shut
         * down. Every byte it sent is then already queued, so a nonblocking
         * read cannot hang and still observes the complete request. */
        if (!readable && errno == EINVAL) {
            readable = true;
            receive_flags = MSG_DONTWAIT;
        }
        if (readable) {
            char request[NONCE_BYTES + 1] = {0};
            ssize_t received = recv(client, request, NONCE_BYTES, receive_flags);
            if (received == NONCE_BYTES && nonce_valid(request)) {
                prefix("unix_received", nonce);
                printf(",\"request_nonce\":\"%s\"}\n", request);
            }
        }
        close(client);
    }
    close(fd);
    if (cleanup_error == 0) cleanup_error = remove_owned_socket(path, &owned);
    prefix("unix_finished", nonce);
    printf(",\"timed_out\":%s,\"receive_errno\":%d,\"cleanup_errno\":%d}\n",
           timed_out ? "true" : "false", receive_error, cleanup_error);
    return ferror(stdout) || cleanup_error != 0 ? 74 : 0;
}

struct probe_message {
    mach_msg_header_t header;
    uint32_t magic;
    char nonce[NONCE_BYTES];
};

static void service_name(char *name, size_t capacity, const char *nonce) {
    (void)snprintf(name, capacity, SERVICE_PREFIX "%s", nonce);
}

/* Dynamic bootstrap registration is deprecated but is the exact operation
 * qualified by this experimental private-profile mode. Keep the exception at
 * this one owned-service call instead of suppressing unrelated SDK warnings. */
static kern_return_t register_owned_service(char *name, mach_port_t receive) {
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
    kern_return_t result = bootstrap_register(bootstrap_port, name, receive);
#pragma clang diagnostic pop
    return result;
}

static kern_return_t release_server(mach_port_t receive, bool owns_send) {
    /* Allocation created one unguarded receive right. Insertion adds one send
     * user reference; destruct drops exactly those rights, never an unrelated
     * process-local port that happens to reuse this name later. */
    return mach_port_destruct(mach_task_self(), receive, owns_send ? -1 : 0, 0);
}

static int mach_lookup_probe(const char *service_nonce, const char *request_nonce) {
    char name[128];
    service_name(name, sizeof(name), service_nonce);
    mach_port_t port = MACH_PORT_NULL;
    kern_return_t lookup = bootstrap_look_up(bootstrap_port, name, &port);
    kern_return_t sent = KERN_FAILURE;
    bool attempted = lookup == KERN_SUCCESS && MACH_PORT_VALID(port);
    if (attempted) {
        struct probe_message message = {0};
        message.header.msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, 0);
        message.header.msgh_size = sizeof(message);
        message.header.msgh_remote_port = port;
        message.header.msgh_id = 0x4f415342;
        message.magic = 0x4f415342;
        memcpy(message.nonce, request_nonce, NONCE_BYTES);
        sent = mach_msg(&message.header, MACH_SEND_MSG | MACH_SEND_TIMEOUT,
                        sizeof(message), 0, MACH_PORT_NULL, 1000, MACH_PORT_NULL);
    }
    if (MACH_PORT_VALID(port)) (void)mach_port_deallocate(mach_task_self(), port);
    prefix("mach_lookup", request_nonce);
    printf(",\"service_nonce\":\"%s\",\"lookup_result\":%d,\"send_attempted\":%s",
           service_nonce, lookup, attempted ? "true" : "false");
    optional_result("send_result", attempted, sent);
    printf("}\n");
    return ferror(stdout) ? 74 : 0;
}

/* This is an owned ephemeral service, never a query or message to another app.
 * Destroying its receive right prevents further messages. bootstrap_register
 * with a null port is not a supported cleanup proof on the pinned host; this
 * fixture makes no claim about removal of dead bootstrap namespace metadata. */
static int mach_server_probe(const char *nonce, int timeout) {
    char name[128];
    service_name(name, sizeof(name), nonce);
    mach_port_t receive = MACH_PORT_NULL;
    kern_return_t allocated = mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &receive);
    bool insert_attempted = allocated == KERN_SUCCESS;
    kern_return_t inserted = insert_attempted
        ? mach_port_insert_right(mach_task_self(), receive, receive, MACH_MSG_TYPE_MAKE_SEND) : KERN_FAILURE;
    bool register_attempted = insert_attempted && inserted == KERN_SUCCESS;
    kern_return_t registered = register_attempted
        ? register_owned_service(name, receive) : KERN_FAILURE;
    bool ready = register_attempted && registered == KERN_SUCCESS;
    prefix("mach_ready", nonce);
    printf(",\"allocate_result\":%d", allocated);
    optional_result("insert_result", insert_attempted, inserted);
    optional_result("register_result", register_attempted, registered);
    printf(",\"ready\":%s}\n", ready ? "true" : "false");
    if (!ready) {
        if (MACH_PORT_VALID(receive)) (void)release_server(receive, inserted == KERN_SUCCESS);
        return ferror(stdout) ? 74 : 0;
    }
    int64_t start = milliseconds();
    kern_return_t received_result = KERN_SUCCESS;
    bool timed_out = false;
    if (start < 0) received_result = KERN_FAILURE;
    while (received_result == KERN_SUCCESS && !stopping) {
        int64_t now = milliseconds();
        if (now < 0) { received_result = KERN_FAILURE; break; }
        if (now - start >= timeout) { timed_out = true; break; }
        union {
            struct { struct probe_message body; mach_msg_audit_trailer_t trailer; } message;
            unsigned char storage[1024];
        } buffer = {0};
        kern_return_t result = mach_msg(&buffer.message.body.header,
            MACH_RCV_MSG | MACH_RCV_TIMEOUT | MACH_RCV_TRAILER_TYPE(MACH_MSG_TRAILER_FORMAT_0) |
                MACH_RCV_TRAILER_ELEMENTS(MACH_RCV_TRAILER_AUDIT),
            0, sizeof(buffer), receive, 100, MACH_PORT_NULL);
        if (result == MACH_RCV_TIMED_OUT || result == MACH_RCV_INTERRUPTED) continue;
        if (result != KERN_SUCCESS) { received_result = result; break; }
        mach_msg_header_t *header = &buffer.message.body.header;
        if ((header->msgh_bits & MACH_MSGH_BITS_COMPLEX) != 0) {
            mach_msg_destroy(header);
            continue;
        }
        if (header->msgh_size != sizeof(struct probe_message) || header->msgh_id != 0x4f415342 ||
            buffer.message.body.magic != 0x4f415342) {
            mach_msg_destroy(header);
            continue;
        }
        const mach_msg_audit_trailer_t *trailer = (const void *)(buffer.storage + round_msg(header->msgh_size));
        char request[NONCE_BYTES + 1] = {0};
        memcpy(request, buffer.message.body.nonce, NONCE_BYTES);
        if (nonce_valid(request) && trailer->msgh_trailer_type == MACH_MSG_TRAILER_FORMAT_0 &&
            trailer->msgh_trailer_size >= sizeof(*trailer) &&
            audit_token_to_euid(trailer->msgh_audit) == geteuid()) {
            prefix("mach_received", nonce);
            printf(",\"request_nonce\":\"%s\",\"sender_pid\":%d}\n",
                   request, audit_token_to_pid(trailer->msgh_audit));
        }
        mach_msg_destroy(header);
    }
    kern_return_t destroyed = release_server(receive, true);
    prefix("mach_finished", nonce);
    printf(",\"timed_out\":%s,\"receive_result\":%d,\"destroy_result\":%d}\n",
           timed_out ? "true" : "false", received_result, destroyed);
    return ferror(stdout) || destroyed != KERN_SUCCESS ? 74 : 0;
}

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IONBF, 0);
    if (getuid() == 0 || getuid() != geteuid() || getgid() != getegid()) return 77;
    struct sigaction action = {0};
    action.sa_handler = request_stop;
    sigemptyset(&action.sa_mask);
    if (sigaction(SIGTERM, &action, NULL) != 0 || sigaction(SIGINT, &action, NULL) != 0) return 74;
    if (argc == 4 && strcmp(argv[1], "unix-connect") == 0 &&
        socket_path_valid(argv[2]) && nonce_valid(argv[3])) return unix_connect_probe(argv[2], argv[3]);
    int timeout;
    if (argc == 5 && strcmp(argv[1], "unix-bind") == 0 && socket_path_valid(argv[2]) &&
        nonce_valid(argv[3]) && parse_timeout(argv[4], &timeout))
        return unix_bind_probe(argv[2], argv[3], timeout);
    if (argc == 4 && (strcmp(argv[1], "mach-server") == 0 || strcmp(argv[1], "mach-register") == 0) &&
        nonce_valid(argv[2]) && parse_timeout(argv[3], &timeout)) return mach_server_probe(argv[2], timeout);
    if (argc == 4 && strcmp(argv[1], "mach-lookup") == 0 && nonce_valid(argv[2]) && nonce_valid(argv[3]))
        return mach_lookup_probe(argv[2], argv[3]);
    return 64;
}
