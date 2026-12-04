// SPDX-License-Identifier: Apache-2.0
// Use the public SDK ABI in C; Rust receives a small, version-independent record.
#include <libproc.h>
#include <sys/proc_info.h>
#include <sys/socket.h>
#include <sys/sysctl.h>
#include <sys/proc.h>
#include <mach/mach_time.h>
#include <netinet/in.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

struct native_socket_owner {
    int32_t pid, fd;
    uint64_t birth_sec, birth_usec, socket_id;
    char path[4096];
};

int native_cpu_timebase(uint32_t *numer, uint32_t *denom) {
    mach_timebase_info_data_t info = {0};
    if (mach_timebase_info(&info) != 0 || info.numer == 0 || info.denom == 0) return -1;
    *numer = info.numer;
    *denom = info.denom;
    return 0;
}

// libproc's BSD queries return ESRCH for unreaped zombies on current Darwin.
// KERN_PROC_PID includes them. Require the exact PID, state and all user IDs;
// an unavailable or live process never counts as a confirmed zombie.
int native_process_zombie(int32_t pid, uint32_t uid) {
    struct kinfo_proc info;
    memset(&info, 0, sizeof(info));
    size_t size = sizeof(info);
    int mib[] = {CTL_KERN, KERN_PROC, KERN_PROC_PID, pid};
    if (pid <= 0 || sysctl(mib, 4, &info, &size, NULL, 0) != 0 || size != sizeof(info)) return 0;
    return info.kp_proc.p_pid == pid && info.kp_proc.p_stat == SZOMB &&
           info.kp_eproc.e_ucred.cr_uid == uid && info.kp_eproc.e_pcred.p_ruid == uid &&
           info.kp_eproc.e_pcred.p_svuid == uid;
}

// Darwin exposes SO_ACCEPTCONN as an internal socket flag, but rejects it as
// a getsockopt query. Read the current process's actual descriptor through the
// public SDK socket-info ABI instead; no caller-supplied process is inspected.
int native_tcp_listener(int fd) {
    struct socket_fdinfo info;
    memset(&info, 0, sizeof(info));
    if (proc_pidfdinfo(getpid(), fd, PROC_PIDFDSOCKETINFO, &info, sizeof(info)) != sizeof(info)) return -1;
    return info.psi.soi_kind == SOCKINFO_TCP && info.psi.soi_type == SOCK_STREAM &&
           info.psi.soi_family == AF_INET && info.psi.soi_proto.pri_tcp.tcpsi_state == TSI_S_LISTEN;
}

// Only IPv4 loopback TCP is used by the native broker. mode=1 identifies a
// listening service, mode=0 the exact connected client tuple. Never use a
// pathname or a caller-supplied PID as connection attribution.
int native_socket_owner(uint32_t uid, uint16_t local_port, uint16_t remote_port,
                        int mode, struct native_socket_owner *out) {
    const int cap = 16384;
    const int max_fds = 1024 * 1024;
    int fd_capacity = cap;
    pid_t *pids = calloc((size_t)cap, sizeof(*pids));
    struct proc_fdinfo *fds = calloc((size_t)cap, sizeof(*fds));
    if (!pids || !fds) { free(pids); free(fds); return -1; }
    int count = proc_listpids(PROC_UID_ONLY, uid, pids, cap * (int)sizeof(*pids));
    int found = 0, result = -1;
    if (count <= 0 || count >= cap * (int)sizeof(*pids)) goto done;
    for (int i = 0; i < count / (int)sizeof(*pids); ++i) {
        if (pids[i] <= 0) continue;
        struct proc_bsdinfo before, after;
        if (proc_pidinfo(pids[i], PROC_PIDTBSDINFO, 0, &before, sizeof(before)) != sizeof(before)) {
            if (errno == ESRCH) continue;
            result = -2; goto done;
        }
        if (before.pbi_uid != uid || before.pbi_ruid != uid || before.pbi_svuid != uid) continue;
        int bytes;
        for (;;) {
            errno = 0;
            bytes = proc_pidinfo(pids[i], PROC_PIDLISTFDS, 0, fds, fd_capacity * (int)sizeof(*fds));
            // The process exited after its record was read. It holds no
            // socket any more, as for the vanished processes skipped above.
            if (bytes == 0 && errno == ESRCH) break;
            if (bytes < 0 || (bytes == 0 && errno != 0)) {result=-4;goto done;}
            if (bytes < fd_capacity * (int)sizeof(*fds)) break;
            // A full buffer is not a complete inventory. Grow to a bounded
            // maximum (also used by the runner's FD closure census), then
            // refuse attribution if the process still cannot be inventoried.
            if (fd_capacity == max_fds) {result=-4;goto done;}
            fd_capacity *= 2;
            struct proc_fdinfo *larger = realloc(fds, (size_t)fd_capacity * sizeof(*fds));
            if (larger == NULL) {result=-1;goto done;}
            fds = larger;
        }
        if (bytes % (int)sizeof(*fds) != 0) {result=-4;goto done;}
        for (int j = 0; j < bytes / (int)sizeof(*fds); ++j) {
            if (fds[j].proc_fdtype != PROX_FDTYPE_SOCKET) continue;
            struct socket_fdinfo sock;
            if (proc_pidfdinfo(pids[i], (int)fds[j].proc_fd, PROC_PIDFDSOCKETINFO, &sock, sizeof(sock)) != sizeof(sock)) {
                if (errno == ESRCH || errno == EBADF || errno == ENOENT) continue;
                result=-8; goto done;
            }
            if (sock.psi.soi_kind != SOCKINFO_TCP || sock.psi.soi_type != SOCK_STREAM || sock.psi.soi_family != AF_INET) continue;
            const struct in_sockinfo *in = &sock.psi.soi_proto.pri_tcp.tcpsi_ini;
            if (ntohs((uint16_t)in->insi_lport) != local_port ||
                in->insi_laddr.ina_46.i46a_addr4.s_addr != htonl(INADDR_LOOPBACK)) continue;
            if (mode) {
                if (sock.psi.soi_proto.pri_tcp.tcpsi_state != TSI_S_LISTEN) continue;
            } else if (ntohs((uint16_t)in->insi_fport) != remote_port ||
                       in->insi_faddr.ina_46.i46a_addr4.s_addr != htonl(INADDR_LOOPBACK) ||
                       sock.psi.soi_proto.pri_tcp.tcpsi_state != TSI_S_ESTABLISHED) continue;
            if (proc_pidinfo(pids[i], PROC_PIDTBSDINFO, 0, &after, sizeof(after)) != sizeof(after) ||
                after.pbi_start_tvsec != before.pbi_start_tvsec || after.pbi_start_tvusec != before.pbi_start_tvusec ||
                after.pbi_uid != uid || after.pbi_ruid != uid || after.pbi_svuid != uid) goto done;
            // A connected socket with a second holder is an ambiguous peer.
            // A listening socket that forked workers inherited has several
            // holders, all of this UID, and stays one service; only a second,
            // different listening socket is ambiguous. Report its first holder.
            if (found && (out->socket_id != sock.psi.soi_so || (!mode && out->pid != pids[i]))) {result=-6;goto done;}
            if (found && out->pid != pids[i]) continue;
            out->pid = pids[i]; out->fd = (int)fds[j].proc_fd;
            out->birth_sec = before.pbi_start_tvsec; out->birth_usec = before.pbi_start_tvusec;
            out->socket_id = sock.psi.soi_so;
            memset(out->path, 0, sizeof(out->path));
            if (proc_pidpath(pids[i], out->path, sizeof(out->path)) <= 0) goto done;
            found = 1;
        }
    }
    result = found ? 0 : 1;
done:
    free(fds); free(pids); return result;
}

// Snapshot an actual process edge. A different UID terminates ancestry rather
// than contributing an authorization-capable ancestor from the host.
int native_process_owner(int32_t pid, uint32_t uid, struct native_socket_owner *out, int32_t *parent) {
    struct proc_bsdinfo before, after;
    char path[4096] = {0};
    if (proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &before, sizeof(before)) != sizeof(before)) return -1;
    if (before.pbi_uid != uid || before.pbi_ruid != uid || before.pbi_svuid != uid) return 1;
    memset(out, 0, sizeof(*out));
    if (proc_pidpath(pid, out->path, sizeof(out->path)) <= 0 || proc_pidpath(pid, path, sizeof(path)) <= 0) return -1;
    if (proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &after, sizeof(after)) != sizeof(after) ||
        before.pbi_start_tvsec != after.pbi_start_tvsec || before.pbi_start_tvusec != after.pbi_start_tvusec ||
        before.pbi_ppid != after.pbi_ppid || after.pbi_uid != uid || after.pbi_ruid != uid || after.pbi_svuid != uid ||
        memcmp(path, out->path, sizeof(path)) != 0) return -1;
    out->pid = pid; out->fd = -1;
    out->birth_sec = before.pbi_start_tvsec; out->birth_usec = before.pbi_start_tvusec;
    *parent = (int32_t)before.pbi_ppid;
    return 0;
}
