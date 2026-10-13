#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

/* A deliberately small executable: App Sandbox must activate before main.
 * The caller supplies only synthetic fixture paths, never user data. */
int main(int argc, char **argv) {
    if (argc == 1 || (argc == 2 && strcmp(argv[1], "ready") == 0)) {
        puts("appsandbox-probe-ready");
        return 0;
    }
    if (argc == 3 && (strcmp(argv[1], "read") == 0 || strcmp(argv[1], "follow") == 0)) {
        int flags = O_RDONLY;
        if (strcmp(argv[1], "read") == 0) flags |= O_NOFOLLOW;
        int fd = open(argv[2], flags);
        if (fd < 0) {
            printf("open-denied errno=%d\n", errno);
            return 13;
        }
        close(fd);
        puts("open-allowed");
        return 0;
    }
    if (argc == 3 && strcmp(argv[1], "write") == 0) {
        /* Never overwrite an existing file, including a symlink target. */
        int fd = open(argv[2], O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
        if (fd < 0) {
            printf("write-denied errno=%d\n", errno);
            return 13;
        }
        close(fd);
        puts("write-allowed");
        return 0;
    }
    if (argc == 3 && strcmp(argv[1], "remove-fixture") == 0) {
        if (unlink(argv[2]) != 0) return 74;
        return 0;
    }
    if (argc == 3 && strcmp(argv[1], "fd-read") == 0) {
        char *end = NULL;
        long descriptor = strtol(argv[2], &end, 10);
        if (!end || *end || descriptor < 3 || descriptor > 1024) return 64;
        char bytes[4096];
        ssize_t count;
        size_t total = 0;
        /* An intentionally brokered descriptor is a grant. It does not prove
         * the child can acquire the same file using its pathname. */
        while ((count = read((int)descriptor, bytes, sizeof(bytes))) > 0) total += (size_t)count;
        if (count < 0) return 74;
        printf("bytes=%zu\n", total);
        return 0;
    }
    if (argc == 2 && strcmp(argv[1], "cpu") == 0) {
        /* Fixed unsigned arithmetic makes output independently checkable and
         * keeps this work identical in the two signed native executables. */
        uint64_t value = 1;
        for (uint64_t i = 0; i < 10000000; ++i) value = value * UINT64_C(6364136223846793005) + 1;
        printf("checksum=%llu\n", (unsigned long long)value);
        return 0;
    }
    if (argc >= 4 && strcmp(argv[1], "child") == 0) {
        /* The harness selects a bundled helper signed for sandbox inheritance.
         * This is a test hook, not a public arbitrary-command runtime. */
        pid_t child = fork();
        if (child == 0) {
            execv(argv[2], &argv[2]);
            _exit(126);
        }
        if (child < 0) return 71;
        int status = 0;
        while (waitpid(child, &status, 0) < 0) {
            if (errno != EINTR) return 71;
        }
        return WIFEXITED(status) ? WEXITSTATUS(status) : 128 + WTERMSIG(status);
    }
    if (argc == 5 && strcmp(argv[1], "network") == 0) {
        int family = strcmp(argv[2], "ipv6") == 0 ? AF_INET6 : AF_INET;
        int type = strcmp(argv[3], "udp") == 0 ? SOCK_DGRAM : SOCK_STREAM;
        char *end = NULL;
        long port = strtol(argv[4], &end, 10);
        if (!end || *end || port < 1 || port > 65535) return 64;
        int fd = socket(family, type, 0);
        if (fd < 0) {
            printf("network-denied errno=%d\n", errno);
            return 13;
        }
        struct sockaddr_storage address = {0};
        socklen_t size;
        if (family == AF_INET6) {
            struct sockaddr_in6 *v6 = (struct sockaddr_in6 *)&address;
            v6->sin6_family = AF_INET6;
            v6->sin6_port = htons((uint16_t)port);
            v6->sin6_addr = in6addr_loopback;
            size = sizeof(*v6);
        } else {
            struct sockaddr_in *v4 = (struct sockaddr_in *)&address;
            v4->sin_family = AF_INET;
            v4->sin_port = htons((uint16_t)port);
            v4->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            size = sizeof(*v4);
        }
        int result = connect(fd, (struct sockaddr *)&address, size);
        if (result == 0 && type == SOCK_DGRAM) result = send(fd, "probe", 5, 0) == 5 ? 0 : -1;
        int saved_errno = errno;
        close(fd);
        if (result != 0) {
            printf("network-denied errno=%d\n", saved_errno);
            return 13;
        }
        puts("network-allowed");
        return 0;
    }
    fputs("usage: probe [cpu|read PATH|follow PATH|write PATH|fd-read FD|child HELPER MODE ...|network FAMILY TRANSPORT PORT]\n", stderr);
    return 64;
}
