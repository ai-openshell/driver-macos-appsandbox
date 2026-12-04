// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

// Exercise full/truncated FD inventories through the production resolver with
// deterministic SDK-shaped replies; no root or large real FD allocation needed.
#include <assert.h>
#include <errno.h>
#include <libproc.h>
#include <netinet/in.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/proc_info.h>
#include <sys/socket.h>

static int scenario;
static int queries;

// Scenarios 7 to 9 add a second process, 43, that holds a socket too.
static int fixture_pids(uint32_t type, uint32_t uid, void *buffer, int size) {
    (void)type; (void)uid;
    assert(size >= 2 * (int)sizeof(pid_t));
    ((pid_t *)buffer)[0] = 42;
    if (scenario < 7 || scenario > 9) return sizeof(pid_t);
    ((pid_t *)buffer)[1] = 43;
    return 2 * sizeof(pid_t);
}

static int fixture_info(int pid, int flavor, uint64_t arg, void *buffer, int size) {
    (void)arg;
    assert(pid == 42 || (pid == 43 && scenario >= 7 && scenario <= 9));
    if (flavor == PROC_PIDTBSDINFO) {
        assert(size == sizeof(struct proc_bsdinfo));
        struct proc_bsdinfo *info = buffer;
        memset(info, 0, sizeof(*info));
        info->pbi_uid = info->pbi_ruid = info->pbi_svuid = 501;
        info->pbi_start_tvsec = 123;
        info->pbi_start_tvusec = 456;
        return sizeof(*info);
    }
    assert(flavor == PROC_PIDLISTFDS);
    ++queries;
    if (scenario == 1) return size; // Never a complete census.
    if (scenario == 2) return sizeof(struct proc_fdinfo) + 1; // Partial record.
    if (scenario == 3) return -1; // Unavailable evidence.
    if (scenario == 5) {errno = EIO; return 0;} // SDK-style failed query.
    if (scenario == 6) return 0; // A genuinely empty inventory.
    if (scenario == 10) {errno = ESRCH; return 0;} // The process exited.
    if (scenario >= 7) {
        // One socket per process.
        struct proc_fdinfo *fd = buffer;
        memset(fd, 0, sizeof(*fd));
        fd->proc_fdtype = PROX_FDTYPE_SOCKET;
        fd->proc_fd = 333;
        return sizeof(*fd);
    }
    const int count = scenario == 4 ? 20002 : 20001;
    int needed = count * (int)sizeof(struct proc_fdinfo);
    memset(buffer, 0, (size_t)(size < needed ? size : needed));
    if (size < needed) return size;
    struct proc_fdinfo *fds = buffer;
    fds[20000].proc_fdtype = PROX_FDTYPE_SOCKET;
    fds[20000].proc_fd = 333;
    if (scenario == 4) {
        fds[20001].proc_fdtype = PROX_FDTYPE_SOCKET;
        fds[20001].proc_fd = 334;
    }
    return needed;
}

static int fixture_socket(int pid, int fd, int flavor, void *buffer, int size) {
    assert((pid == 42 || pid == 43) && (fd == 333 || fd == 334));
    assert(flavor == PROC_PIDFDSOCKETINFO && size == sizeof(struct socket_fdinfo));
    struct socket_fdinfo *info = buffer;
    memset(info, 0, sizeof(*info));
    info->psi.soi_kind = SOCKINFO_TCP;
    info->psi.soi_type = SOCK_STREAM;
    info->psi.soi_family = AF_INET;
    info->psi.soi_so = (uint64_t)fd;
    info->psi.soi_proto.pri_tcp.tcpsi_state = TSI_S_ESTABLISHED;
    // 7: both processes hold one listening socket, as forked workers do.
    // 8: both hold one connected socket. 9: each has its own listening socket.
    if (scenario == 7 || scenario == 9) info->psi.soi_proto.pri_tcp.tcpsi_state = TSI_S_LISTEN;
    if (scenario == 9) info->psi.soi_so = (uint64_t)pid;
    struct in_sockinfo *in = &info->psi.soi_proto.pri_tcp.tcpsi_ini;
    in->insi_lport = htons(1234);
    in->insi_fport = htons(4321);
    in->insi_laddr.ina_46.i46a_addr4.s_addr = htonl(INADDR_LOOPBACK);
    in->insi_faddr.ina_46.i46a_addr4.s_addr = htonl(INADDR_LOOPBACK);
    return sizeof(*info);
}

static int fixture_path(int pid, void *buffer, uint32_t size) {
    assert((pid == 42 || pid == 43) && size > strlen("/usr/bin/nc"));
    strcpy(buffer, "/usr/bin/nc");
    return strlen(buffer);
}

#define proc_listpids fixture_pids
#define proc_pidinfo fixture_info
#define proc_pidfdinfo fixture_socket
#define proc_pidpath fixture_path
#include "../src/native_socket.c"

int main(void) {
    struct native_socket_owner owner = {0};
    assert(native_socket_owner(501, 1234, 4321, 0, &owner) == 0);
    assert(queries == 2 && owner.pid == 42 && owner.fd == 333);
    assert(owner.birth_sec == 123 && owner.birth_usec == 456);
    assert(native_socket_owner(502, 1234, 4321, 0, &owner) == 1);
    assert(native_socket_owner(501, 1234, 9999, 0, &owner) == 1);
    for (scenario = 1; scenario <= 3; ++scenario) {
        queries = 0;
        assert(native_socket_owner(501, 1234, 4321, 0, &owner) == -4);
        assert(queries <= 7);
    }
    scenario = 4;
    assert(native_socket_owner(501, 1234, 4321, 0, &owner) == -6);
    scenario = 5;
    assert(native_socket_owner(501, 1234, 4321, 0, &owner) == -4);
    scenario = 6;
    assert(native_socket_owner(501, 1234, 4321, 0, &owner) == 1);
    // A listening socket shared by forked workers is one service, reported
    // with its first holder. The same sharing of a connected socket, and a
    // second listening socket on the port, stay ambiguous.
    scenario = 7;
    memset(&owner, 0, sizeof(owner));
    assert(native_socket_owner(501, 1234, 0, 1, &owner) == 0);
    assert(owner.pid == 42 && owner.fd == 333 && owner.socket_id == 333);
    assert(native_socket_owner(501, 1234, 4321, 0, &owner) == 1);
    scenario = 8;
    assert(native_socket_owner(501, 1234, 4321, 0, &owner) == -6);
    assert(native_socket_owner(501, 1234, 0, 1, &owner) == 1);
    scenario = 9;
    assert(native_socket_owner(501, 1234, 0, 1, &owner) == -6);
    // A process that exits during the scan holds no socket; it is skipped
    // like one that vanished earlier, where any other failed query is fatal.
    scenario = 10;
    assert(native_socket_owner(501, 1234, 4321, 0, &owner) == 1);
    return 0;
}
