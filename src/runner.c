// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <libproc.h>
#include <mach-o/dyld.h>
#include <mach/mach.h>
#include <mach/exception_types.h>
#include <mach/task_special_ports.h>
#include <servers/bootstrap.h>
#include <signal.h>
#include <spawn.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/proc_info.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef APPSANDBOX_PREFLIGHT_CONTROL
#include <CommonCrypto/CommonDigest.h>
#include "native_launch_proof.h"
static struct native_launch_proof_context native_launch_proof;
#endif

extern char **environ;

/* The root helper reserves these accounts exclusively for one sandbox. Keeping
 * the runner outside the operator's UID prevents app-container sharing between
 * the workload and the operator, even if this executable is invoked by hand. */
#define FIRST_DEDICATED_ID 62000U
#define LAST_DEDICATED_ID 62999U
#define MAX_FD_RECORDS (1024U * 1024U)
#define MAX_NONCE 128U
#define SYSTEM_PATH "/usr/bin:/bin:/usr/sbin:/sbin"
/* The helper puts the Command Line Tools first only after checking that root
 * alone can change them. Any other inherited PATH is replaced. */
#define TOOLCHAIN_PATH "/Library/Developer/CommandLineTools/usr/bin:" SYSTEM_PATH

struct preflight_options {
    const char *nonce;
    const char *container;
    const char *read_canary;
    const char *write_canary;
    uint16_t tcp4_port;
    uint16_t tcp6_port;
    uint16_t udp4_port;
    uint16_t udp6_port;
    int inherited_fd;
};

struct preflight_result {
    int container_write_errno;
    int container_read_errno;
    int read_canary_errno;
    int write_canary_errno;
    int tcp4_errno;
    int tcp6_errno;
    int udp4_errno;
    int udp6_errno;
    int inherited_fd_errno;
};

static int fail(const char *operation) {
    fprintf(stderr, "appsandbox runner: %s failed (errno=%d)\n", operation, errno);
    return 77;
}

/* Descriptor numbers can exceed a subsequently lowered RLIMIT_NOFILE. Query
 * the complete kernel list instead of closing only up to the current limit.
 * This program creates no worker threads; fail rather than truncate a list
 * which grew despite the required single-threaded launch. */
static int close_descriptors(bool preserve_proof) {
    for (int attempt = 0; attempt < 4; ++attempt) {
        int needed = proc_pidinfo(getpid(), PROC_PIDLISTFDS, 0, NULL, 0);
        if (needed <= 0) {
            if (needed == 0) errno = EIO;
            return -1;
        }
        size_t capacity = (size_t)needed + 64U * sizeof(struct proc_fdinfo);
        if (capacity > MAX_FD_RECORDS * sizeof(struct proc_fdinfo) || capacity > INT_MAX) {
            errno = EOVERFLOW;
            return -1;
        }
        struct proc_fdinfo *descriptors = malloc(capacity);
        if (descriptors == NULL) return -1;
        int received = proc_pidinfo(getpid(), PROC_PIDLISTFDS, 0, descriptors, (int)capacity);
        if (received <= 0 || (size_t)received % sizeof(*descriptors) != 0) {
            int saved = received < 0 ? errno : EIO;
            free(descriptors);
            errno = saved;
            return -1;
        }
        if ((size_t)received == capacity) {
            free(descriptors);
            continue;
        }
        int close_error = 0;
        for (size_t index = 0; index < (size_t)received / sizeof(*descriptors); ++index) {
            int fd = descriptors[index].proc_fd;
            if (fd >= 3 && !(preserve_proof && fd == 3) && close(fd) != 0 && errno != EBADF && close_error == 0) {
                close_error = errno;
            }
        }
        free(descriptors);
        if (close_error != 0) {
            errno = close_error;
            return -1;
        }
        return 0;
    }
    errno = EAGAIN;
    return -1;
}

static int close_extra_descriptors(void) {
    return close_descriptors(false);
}

#ifndef APPSANDBOX_PREFLIGHT_CONTROL
/* Only a successfully authenticated fixed stage can carry proofFD3 forward.
 * Other descriptors are never preserved by number, range, or caller argument. */
static int close_untrusted_descriptors(void) {
    if (!native_launch_proof.valid) { errno = EPERM; return -1; }
    return close_descriptors(true);
}
#endif

/* _DARWIN_C_SOURCE builds bind getgroups to getgroups$DARWIN_EXTSN, which
 * resolves dynamic membership through opendirectoryd. A sandboxed process
 * without a bootstrap port cannot reach it and gets EINVAL. Identity checks
 * need the kernel credential's groups, so bind the plain symbol everywhere. */
extern int appsandbox_credential_getgroups(int count, gid_t *groups) __asm("_getgroups");

static bool dedicated_identity(gid_t **groups_out, int *count_out) {
    uid_t uid = getuid();
    gid_t gid = getgid();
    if (uid < FIRST_DEDICATED_ID || uid > LAST_DEDICATED_ID || geteuid() != uid ||
        gid < FIRST_DEDICATED_ID || gid > LAST_DEDICATED_ID || getegid() != gid) {
        errno = EPERM;
        return false;
    }
    struct proc_bsdinfo identity = {0};
    if (proc_pidinfo(getpid(), PROC_PIDTBSDINFO, 0, &identity, sizeof(identity)) != sizeof(identity) ||
        identity.pbi_pid != (uint32_t)getpid() || identity.pbi_ruid != uid || identity.pbi_uid != uid ||
        identity.pbi_svuid != uid || identity.pbi_rgid != gid || identity.pbi_gid != gid || identity.pbi_svgid != gid) {
        errno = EPERM;
        return false;
    }
    int count = appsandbox_credential_getgroups(0, NULL);
    if (count < 0) return false;
    gid_t *groups = calloc((size_t)count + 1U, sizeof(*groups));
    if (groups == NULL) return false;
    int received = appsandbox_credential_getgroups(count, groups);
    if (received != count) {
        int saved = received < 0 ? errno : EAGAIN;
        free(groups);
        errno = saved;
        return false;
    }
    for (int index = 0; index < count; ++index) {
        if (groups[index] != gid) {
            free(groups);
            errno = EPERM;
            return false;
        }
    }
    *groups_out = groups;
    *count_out = count;
    return true;
}

#ifndef APPSANDBOX_PREFLIGHT_CONTROL
/* Signature and exact profile validation happen in the trusted launcher before
 * this root-protected bundle is executed. C entry uses the sealed executable
 * bindings and does not call Security or Foundation to authenticate itself. */
static int mach_failure(const char *operation, kern_return_t result) {
    fprintf(stderr, "appsandbox runner: %s failed (kern_return=%d)\n", operation, result);
    errno = EPERM;
    return -1;
}

static int release_send_right(mach_port_t port) {
    if (!MACH_PORT_VALID(port)) return 0;
    kern_return_t result = mach_port_deallocate(mach_task_self(), port);
    return result == KERN_SUCCESS ? 0 : mach_failure("release inspected Mach right", result);
}

/* Root-owned installed executables are measured without Security.framework.
 * Reject symlinks and writable ancestors, so a dedicated UID cannot replace a
 * path between the process-path query and the read. Only root can update it. */
static int native_protected_path(const char *path) {
    if (path[0] != '/' || strlen(path) >= PATH_MAX) { errno = EPERM; return -1; }
    char prefix[PATH_MAX];
    strlcpy(prefix, path, sizeof(prefix));
    for (char *cursor = prefix + 1;; ++cursor) {
        if (*cursor != '/' && *cursor != '\0') continue;
        char saved = *cursor;
        *cursor = '\0';
        struct stat metadata;
        if (lstat(prefix, &metadata) != 0) return -1;
        if (metadata.st_uid != 0 || (saved == '\0' && metadata.st_gid != 0) || (metadata.st_mode & 022) != 0 ||
            (saved != '\0' ? !S_ISDIR(metadata.st_mode) : !S_ISREG(metadata.st_mode))) {
            errno = EPERM;
            return -1;
        }
        *cursor = saved;
        if (saved == '\0') return 0;
    }
}

#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
static int native_file_sha256(const char *path, unsigned char digest[32]) {
    if (native_protected_path(path) != 0) return -1;
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return -1;
    struct stat metadata;
    if (fstat(fd, &metadata) != 0 || !S_ISREG(metadata.st_mode) || metadata.st_uid != 0 ||
        metadata.st_gid != 0 || (metadata.st_mode & 022) != 0 || metadata.st_nlink != 1 ||
        metadata.st_size <= 0 || metadata.st_size > 512 * 1024 * 1024) {
        close(fd);
        errno = EPERM;
        return -1;
    }
    CC_SHA256_CTX hash;
    if (CC_SHA256_Init(&hash) != 1) { close(fd); errno = EIO; return -1; }
    unsigned char buffer[16384];
    off_t total = 0;
    for (;;) {
        ssize_t count = read(fd, buffer, sizeof(buffer));
        if (count < 0 && errno == EINTR) continue;
        if (count < 0) { int saved = errno; close(fd); errno = saved; return -1; }
        if (count == 0) break;
        total += count;
        if (total > metadata.st_size || CC_SHA256_Update(&hash, buffer, (CC_LONG)count) != 1) {
            close(fd); errno = EIO; return -1;
        }
    }
    int closed = close(fd);
    if (closed != 0 || total != metadata.st_size || CC_SHA256_Final(digest, &hash) != 1) {
        errno = EIO;
        return -1;
    }
    return 0;
}

static int native_sha256(const void *bytes, CC_LONG length, unsigned char digest[32]) {
    if (CC_SHA256(bytes, length, digest) == NULL) { errno = EIO; return -1; }
    return 0;
}
#pragma clang diagnostic pop

static bool native_process_identity(pid_t pid, struct proc_bsdinfo *identity) {
    if (pid <= 1 || proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, identity, sizeof(*identity)) != sizeof(*identity)) return false;
    const unsigned char *bytes = native_launch_proof.bytes;
    uid_t uid = native_proof_u32(bytes, NATIVE_PROOF_UID);
    gid_t gid = native_proof_u32(bytes, NATIVE_PROOF_GID);
    return identity->pbi_pid == (uint32_t)pid && identity->pbi_uid == uid &&
           identity->pbi_ruid == uid && identity->pbi_svuid == uid && identity->pbi_gid == gid &&
           identity->pbi_rgid == gid && identity->pbi_svgid == gid && identity->pbi_start_tvusec < 1000000 &&
           identity->pbi_start_tvsec <= (UINT64_MAX - identity->pbi_start_tvusec) / 1000000;
}

static int native_process_executable(pid_t pid, size_t digest_offset) {
    char path[PROC_PIDPATHINFO_MAXSIZE] = {0};
    int length = proc_pidpath(pid, path, sizeof(path));
    if (length <= 0 || (size_t)length >= sizeof(path) || path[0] != '/') { errno = EPERM; return -1; }
    unsigned char digest[32];
    if (native_file_sha256(path, digest) != 0) return -1;
    if (memcmp(digest, native_launch_proof.bytes + digest_offset, sizeof(digest)) != 0) {
        errno = EPERM;
        return -1;
    }
    return 0;
}

/* Root measured this immutable executable before launch. Compare the kernel's
 * text-vnode path without granting the workload access to the supervisor file. */
static int native_supervisor_path(pid_t pid) {
    char path[PROC_PIDPATHINFO_MAXSIZE] = {0};
    int length = proc_pidpath(pid, path, sizeof(path));
    if (length <= 0 || (size_t)length >= sizeof(path) || path[0] != '/') { errno = EPERM; return -1; }
    unsigned char digest[32];
    if (native_sha256(path, (CC_LONG)strlen(path), digest) != 0) return -1;
    if (memcmp(digest, native_launch_proof.bytes + NATIVE_PROOF_SUPERVISOR_PATH, sizeof(digest)) != 0) {
        errno = EPERM;
        return -1;
    }
    return 0;
}

/* Every accepted path starts in the exact supervisor sealed before privilege
 * drop. A fixed helper can add only one named executable hop. Root's vnode
 * proves the immutable task-access slot originated in the authenticated system
 * helper; task special-port names are never compared across IPC namespaces. */
/* Names the last launch-proof check reached, so a rejection is diagnosable
 * from the runner's stderr without weakening any check. */
static const char *native_proof_stage = "none";

static int validate_native_launch_proof(enum native_proof_role role) {
    native_launch_proof.valid = false;
    native_proof_stage = "proof descriptor";
    struct stat metadata;
    int flags = fcntl(NATIVE_PROOF_FD, F_GETFL);
    if (fstat(NATIVE_PROOF_FD, &metadata) != 0 || flags < 0 || (flags & O_ACCMODE) != O_RDONLY ||
        !S_ISREG(metadata.st_mode) || metadata.st_uid != 0 || metadata.st_gid != 0 ||
        (metadata.st_mode & 07777) != 0600 || metadata.st_nlink != 0 || metadata.st_size != NATIVE_PROOF_SIZE) {
        errno = EPERM;
        return -1;
    }
    size_t offset = 0;
    while (offset < NATIVE_PROOF_SIZE) {
        ssize_t count = pread(NATIVE_PROOF_FD, native_launch_proof.bytes + offset, NATIVE_PROOF_SIZE - offset, (off_t)offset);
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) { errno = EPERM; return -1; }
        offset += (size_t)count;
    }
    unsigned char *bytes = native_launch_proof.bytes;
    native_proof_stage = "proof record";
    if (!native_proof_record_valid(bytes)) { errno = EPERM; return -1; }
    native_proof_hex(bytes + NATIVE_PROOF_DESCRIPTOR, 32, native_launch_proof.descriptor_sha256_hex);
    native_proof_hex(bytes + NATIVE_PROOF_CONTRACT, 32, native_launch_proof.contract_sha256_hex);
    native_proof_stage = "taskgated contract digest";
    if (strcmp(native_launch_proof.contract_sha256_hex,
        "0092fb13d78138c9cbe75fcc74ee8f6d9221e9e3e45ee17a4f868eee0fa93151") != 0) { errno = EPERM; return -1; }
    unsigned char digest[32];
    if (native_sha256(bytes, NATIVE_PROOF_SIZE, digest) != 0) return -1;
    native_proof_hex(digest, sizeof(digest), native_launch_proof.root_proof_sha256_hex);
    struct proc_bsdinfo current = {0}, parent = {0}, supervisor = {0};
    pid_t parent_pid = getppid();
    pid_t supervisor_pid = (pid_t)native_proof_u32(bytes, NATIVE_PROOF_SUPERVISOR_PID);
    native_proof_stage = "self and supervisor identity";
    if (!native_process_identity(getpid(), &current) || current.pbi_ppid != (uint32_t)parent_pid ||
        !native_process_identity(supervisor_pid, &supervisor) ||
        supervisor.pbi_start_tvsec * 1000000 + supervisor.pbi_start_tvusec !=
            native_proof_u64(bytes, NATIVE_PROOF_SUPERVISOR_BIRTH)) { errno = EPERM; return -1; }
    size_t self_hash;
    bool indirect;
    size_t parent_hash = NATIVE_PROOF_RUNNER_HASH;
    switch (role) {
        case NATIVE_PROOF_RUNNER: self_hash = NATIVE_PROOF_RUNNER_HASH; indirect = false; break;
        case NATIVE_PROOF_INHERIT: self_hash = NATIVE_PROOF_INHERIT_HASH; indirect = true; break;
        case NATIVE_PROOF_CAPABILITY_PARENT: self_hash = NATIVE_PROOF_CAPABILITIES_HASH; indirect = false; break;
        case NATIVE_PROOF_CAPABILITY_CHILD:
            self_hash = NATIVE_PROOF_CAPABILITIES_HASH; parent_hash = NATIVE_PROOF_CAPABILITIES_HASH; indirect = true; break;
        case NATIVE_PROOF_CAPABILITY_CONTROL: self_hash = NATIVE_PROOF_NATIVE_CAPABILITIES_HASH; indirect = false; break;
        default: errno = EPERM; return -1;
    }
    native_proof_stage = "parent ancestry";
    if (indirect) {
        if (parent_pid == supervisor_pid || !native_process_identity(parent_pid, &parent) ||
            parent.pbi_ppid != (uint32_t)supervisor_pid || native_process_executable(parent_pid, parent_hash) != 0) {
            errno = EPERM; return -1;
        }
    } else if (parent_pid != supervisor_pid) { errno = EPERM; return -1; }
    native_proof_stage = "self executable digest";
    if (native_process_executable(getpid(), self_hash) != 0) return -1;
    native_proof_stage = "supervisor executable path";
    if (native_supervisor_path(supervisor_pid) != 0) return -1;
    native_proof_stage = "parent unchanged";
    if (getppid() != parent_pid) return -1;
    struct proc_bsdinfo checked = {0};
    native_proof_stage = "supervisor unchanged";
    if (!native_process_identity(supervisor_pid, &checked) ||
        checked.pbi_start_tvsec != supervisor.pbi_start_tvsec || checked.pbi_start_tvusec != supervisor.pbi_start_tvusec) {
        errno = EPERM; return -1;
    }
    /* A trusted spawn action must opt back into inheritance. Arbitrary exec
     * paths cannot leak the root proof merely because this stage retained it. */
    native_proof_stage = "proof close-on-exec";
    if (fcntl(NATIVE_PROOF_FD, F_SETFD, FD_CLOEXEC) != 0) return -1;
    native_proof_stage = "accepted";
    native_launch_proof.valid = true;
    return 0;
}

struct native_task_access {
    mach_port_t port;
    kern_return_t getter_result;
    mach_port_type_t right_type;
};

static int release_authenticated_task_access(struct native_task_access *held) {
    int result = release_send_right(held->port);
    held->port = MACH_PORT_NULL;
    return result;
}

/* A getter-owned reference stays live throughout inventory. Comparing this
 * name inside the same process identifies exactly that immutable slot's SEND
 * right. Failed acquisition releases its reference and leaves no held name. */
static int hold_authenticated_task_access(struct native_task_access *held) {
    memset(held, 0, sizeof(*held));
    if (!native_launch_proof.valid) { errno = EPERM; return -1; }
    held->getter_result = task_get_special_port(mach_task_self(), TASK_ACCESS_PORT, &held->port);
    kern_return_t typed = MACH_PORT_VALID(held->port) ? mach_port_type(mach_task_self(), held->port, &held->right_type) : KERN_INVALID_NAME;
    if (held->getter_result != KERN_SUCCESS || typed != KERN_SUCCESS || held->right_type != MACH_PORT_TYPE_SEND) {
        (void)release_authenticated_task_access(held);
        errno = EPERM;
        return -1;
    }
    return 0;
}

static int require_single_thread(void) {
    thread_act_array_t threads = NULL;
    mach_msg_type_number_t count = 0;
    kern_return_t result = task_threads(mach_task_self(), &threads, &count);
    if (result != KERN_SUCCESS) return mach_failure("enumerate task threads", result);
    int failed = 0;
    for (mach_msg_type_number_t index = 0; index < count; ++index) {
        if (release_send_right(threads[index]) != 0) failed = -1;
    }
    if (threads != NULL) {
        result = vm_deallocate(mach_task_self(), (vm_address_t)threads, count * sizeof(*threads));
        if (result != KERN_SUCCESS) failed = mach_failure("release task thread list", result);
    }
    if (count != 1) {
        errno = EPERM;
        failed = -1;
    }
    return failed;
}

static int require_pipe_stdio(void) {
    for (int fd = 0; fd <= 2; ++fd) {
        struct stat metadata;
        if (fstat(fd, &metadata) != 0) return -1;
        int flags = fcntl(fd, F_GETFL);
        if (flags == -1) return -1;
        int expected = fd == 0 ? O_RDONLY : O_WRONLY;
        if (!S_ISFIFO(metadata.st_mode) || (flags & O_ACCMODE) != expected) {
            errno = EPERM;
            return -1;
        }
    }
    return 0;
}

/* Terminal mode admits only a fresh pseudo-terminal from the executor: fds 0-2
 * are one read-write character device that is the controlling terminal of the
 * runner's session, with the runner's group in the foreground. The runner must
 * lead that session; its fixed helper must be a direct child in the runner's
 * group. A terminal controls at most one session and a session leader can
 * only acquire one after setsid, so this cannot be the operator's, the
 * gateway's or another exec's terminal. proc_pidinfo reports the kernel's
 * session and terminal state without a tty ioctl, which App Sandbox mediates
 * on /dev/ttys* nodes. */
static int require_terminal_stdio(bool inherited) {
    struct stat first = {0};
    for (int fd = 0; fd <= 2; ++fd) {
        struct stat metadata;
        if (fstat(fd, &metadata) != 0) return -1;
        int flags = fcntl(fd, F_GETFL);
        if (flags == -1) return -1;
        if (fd == 0) first = metadata;
        if (!S_ISCHR(metadata.st_mode) || (flags & O_ACCMODE) != O_RDWR || metadata.st_rdev != first.st_rdev ||
            metadata.st_dev != first.st_dev || metadata.st_ino != first.st_ino) {
            errno = EPERM;
            return -1;
        }
    }
    pid_t self = getpid();
    pid_t leader = inherited ? getppid() : self;
    struct proc_bsdinfo session = {0};
    if (leader <= 1 || getsid(0) != leader || getpgrp() != leader ||
        proc_pidinfo(self, PROC_PIDTBSDINFO, 0, &session, sizeof(session)) != sizeof(session) ||
        session.pbi_pid != (uint32_t)self || (session.pbi_flags & PROC_FLAG_CONTROLT) == 0 ||
        ((session.pbi_flags & PROC_FLAG_SLEADER) != 0) == inherited ||
        session.e_tdev != (uint32_t)first.st_rdev || session.e_tpgid != (uint32_t)leader) {
        errno = EPERM;
        return -1;
    }
    return 0;
}

static int require_empty_registered_ports(void) {
    mach_port_array_t ports = NULL;
    mach_msg_type_number_t count = 0;
    kern_return_t result = mach_ports_lookup(mach_task_self(), &ports, &count);
    if (result != KERN_SUCCESS) return mach_failure("read registered ports", result);
    int failed = 0;
    for (mach_msg_type_number_t index = 0; index < count; ++index) {
        if (ports[index] != MACH_PORT_NULL) failed = -1;
        if (release_send_right(ports[index]) != 0) failed = -1;
    }
    if (ports != NULL) {
        result = vm_deallocate(mach_task_self(), (vm_address_t)ports, count * sizeof(*ports));
        if (result != KERN_SUCCESS) failed = mach_failure("release registered port list", result);
    }
    if (failed != 0) errno = EPERM;
    return failed;
}

static int require_empty_exception_ports(mach_port_t owner, bool thread) {
    exception_mask_t masks[EXC_TYPES_COUNT] = {0};
    mach_port_t ports[EXC_TYPES_COUNT] = {0};
    exception_behavior_t behaviors[EXC_TYPES_COUNT] = {0};
    thread_state_flavor_t flavors[EXC_TYPES_COUNT] = {0};
    mach_msg_type_number_t count = EXC_TYPES_COUNT;
    exception_mask_t all = EXC_MASK_ALL | EXC_MASK_CRASH | EXC_MASK_CORPSE_NOTIFY;
    kern_return_t result = thread ?
        thread_get_exception_ports(owner, all, masks, &count, ports, behaviors, flavors) :
        task_get_exception_ports(owner, all, masks, &count, ports, behaviors, flavors);
    if (result != KERN_SUCCESS) return mach_failure("read exception ports", result);
    if (count > EXC_TYPES_COUNT) { errno = EOVERFLOW; return -1; }
    int failed = 0;
    for (mach_msg_type_number_t index = 0; index < count; ++index) {
        if (ports[index] != MACH_PORT_NULL) failed = -1;
        if (release_send_right(ports[index]) != 0) failed = -1;
    }
    if (failed != 0) errno = EPERM;
    return failed;
}

/* A selector the kernel rejects with no right cannot hold one. This holds on
 * any build; every other getter error still fails. */
static bool resource_slot_absent(int selector, kern_return_t result, mach_port_t port) {
    return selector == TASK_RESOURCE_NOTIFY_PORT && result == KERN_INVALID_ARGUMENT && port == MACH_PORT_NULL;
}

/* A right in the debug-control slot whose receive right this task holds was
 * created by this image after exec and reaches no other task, so it is cleared
 * in either mode without inspecting its queue. Any other right is foreign:
 * normal mode clears it and require_empty mode fails, as for other slots. */
static int normalize_special_port(int selector, bool require_empty) {
    if (selector == TASK_ACCESS_PORT) {
        struct native_task_access held;
        if (hold_authenticated_task_access(&held) != 0) return -1;
        return release_authenticated_task_access(&held);
    }
    for (bool cleared = false;; cleared = true) {
        mach_port_t port = MACH_PORT_NULL;
        kern_return_t result = task_get_special_port(mach_task_self(), selector, &port);
        if (resource_slot_absent(selector, result, port)) return 0;
        if (result != KERN_SUCCESS) return mach_failure("read task special port", result);
        mach_port_type_t type = 0;
        bool owned = selector == TASK_DEBUG_CONTROL_PORT && MACH_PORT_VALID(port) &&
                     mach_port_type(mach_task_self(), port, &type) == KERN_SUCCESS &&
                     (type & MACH_PORT_TYPE_RECEIVE) != 0;
        bool empty = port == MACH_PORT_NULL;
        if (release_send_right(port) != 0) return -1;
        if (empty) return 0;
        if (cleared || (require_empty && !owned)) {
            fprintf(stderr, "appsandbox runner: task special port %d must be null\n", selector);
            errno = EPERM;
            return -1;
        }
        result = task_set_special_port(mach_task_self(), selector, MACH_PORT_NULL);
        if (result != KERN_SUCCESS) return mach_failure("clear task special port", result);
    }
}

/* Kernel process creation copies these slots into the fresh IPC namespace.
 * Preserve only the root-authenticated immutable task-access slot; clear the
 * other external slots before spawning and inspect in the new fixed helper.
 * Unknown/unsupported selectors fail except for a resource-notification slot
 * the kernel does not provide. Ordinary immutable self/host ports
 * remain; deleting arbitrary names would destroy libSystem guarded reply ports. */
static int sanitize_mach_capabilities(bool require_empty) {
    kern_return_t result;
    if (!require_empty) {
        result = mach_ports_register(mach_task_self(), NULL, 0);
        if (result != KERN_SUCCESS) return mach_failure("clear registered ports", result);
    }
    if (require_empty_registered_ports() != 0) return -1;
    mach_port_t thread = mach_thread_self();
    exception_mask_t all = EXC_MASK_ALL | EXC_MASK_CRASH | EXC_MASK_CORPSE_NOTIFY;
    int failed = 0;
    if (!require_empty) {
        result = task_set_exception_ports(mach_task_self(), all, MACH_PORT_NULL, EXCEPTION_DEFAULT, THREAD_STATE_NONE);
        if (result != KERN_SUCCESS) failed = mach_failure("clear task exception ports", result);
        if (failed == 0) {
            result = thread_set_exception_ports(thread, all, MACH_PORT_NULL, EXCEPTION_DEFAULT, THREAD_STATE_NONE);
            if (result != KERN_SUCCESS) failed = mach_failure("clear thread exception ports", result);
        }
    }
    if (failed == 0 && require_empty_exception_ports(mach_task_self(), false) != 0) failed = -1;
    if (failed == 0 && require_empty_exception_ports(thread, true) != 0) failed = -1;
    if (release_send_right(thread) != 0) failed = -1;
    if (failed != 0) return -1;
    if (normalize_special_port(TASK_ACCESS_PORT, true) != 0 ||
        normalize_special_port(TASK_BOOTSTRAP_PORT, require_empty) != 0 ||
        normalize_special_port(TASK_DEBUG_CONTROL_PORT, require_empty) != 0 ||
        normalize_special_port(TASK_RESOURCE_NOTIFY_PORT, require_empty) != 0) return -1;
    if (require_empty && bootstrap_port != MACH_PORT_NULL) { errno = EPERM; return -1; }
    if (!require_empty) {
        mach_port_t cached_bootstrap = bootstrap_port;
        bootstrap_port = MACH_PORT_NULL;
        if (release_send_right(cached_bootstrap) != 0) return -1;
    }
    return 0;
}

static bool protected_environment_key(const char *entry, size_t length) {
    const char *prefixes[] = {"LD_", "DYLD_", "OPENSHELL_", "SUPERVISOR_", "GATEWAY_",
                              "SSH_", "XPC_", "__XPC_", "__CF_"};
    for (size_t index = 0; index < sizeof(prefixes) / sizeof(prefixes[0]); ++index) {
        size_t prefix_length = strlen(prefixes[index]);
        if (length >= prefix_length && strncmp(entry, prefixes[index], prefix_length) == 0) return true;
    }
    const char *names[] = {"SECURITYSESSIONID", "CFFIXED_USER_HOME", "APP_SANDBOX_CONTAINER_ID"};
    for (size_t index = 0; index < sizeof(names) / sizeof(names[0]); ++index) {
        if (length == strlen(names[index]) && strncmp(entry, names[index], length) == 0) return true;
    }
    return false;
}

static int sanitize_environment(void) {
    for (size_t index = 0; environ[index] != NULL;) {
        const char *equals = strchr(environ[index], '=');
        if (equals == NULL) {
            errno = EINVAL;
            return -1;
        }
        size_t length = (size_t)(equals - environ[index]);
        if (!protected_environment_key(environ[index], length)) {
            ++index;
            continue;
        }
        char *name = strndup(environ[index], length);
        if (name == NULL) return -1;
        int result = unsetenv(name);
        free(name);
        if (result != 0) return -1;
    }
    const char *path = getenv("PATH");
    if (path != NULL && strcmp(path, TOOLCHAIN_PATH) == 0) return 0;
    return setenv("PATH", SYSTEM_PATH, 1);
}

static volatile sig_atomic_t forwarded_signal = 0;

static void record_parent_signal(int signal_number) {
    if (signal_number != SIGCHLD) forwarded_signal = signal_number;
}

/* Pipe mode forwards every termination request. In terminal mode the line
 * discipline already sends ^C, ^\ and job-control stops to the whole foreground
 * group, which includes the workload. Forwarding INT or QUIT again would deliver
 * them twice, and a stop would suspend the runner, so the runner ignores those
 * and forwards only TERM and HUP. The child restores every one to default. */
static const int pipe_forwarded_signals[] = {SIGTERM, SIGINT, SIGHUP, SIGQUIT};
static const int terminal_forwarded_signals[] = {SIGTERM, SIGHUP};
static const int terminal_ignored_signals[] = {SIGINT, SIGQUIT, SIGTSTP, SIGTTIN, SIGTTOU};

static void runner_signal_sets(bool terminal, sigset_t *forwarded, sigset_t *ignored, sigset_t *child_default) {
    const int *forward = terminal ? terminal_forwarded_signals : pipe_forwarded_signals;
    size_t forward_count = terminal ? sizeof(terminal_forwarded_signals) / sizeof(terminal_forwarded_signals[0]) :
                                      sizeof(pipe_forwarded_signals) / sizeof(pipe_forwarded_signals[0]);
    sigemptyset(forwarded);
    sigemptyset(ignored);
    for (size_t index = 0; index < forward_count; ++index) sigaddset(forwarded, forward[index]);
    if (terminal) {
        for (size_t index = 0; index < sizeof(terminal_ignored_signals) / sizeof(terminal_ignored_signals[0]); ++index) {
            sigaddset(ignored, terminal_ignored_signals[index]);
        }
    }
    *child_default = *forwarded;
    sigaddset(child_default, SIGCHLD);
    for (int signal_number = 1; signal_number < NSIG; ++signal_number) {
        if (sigismember(ignored, signal_number) == 1) sigaddset(child_default, signal_number);
    }
}

/* Public posix_spawn creates the child without libc atfork callbacks that can
 * restore cached registered rights. The fixed helper rechecks every slot after
 * exec before accepting a workload. The parent only forwards termination and waits for its
 * unreaped child, so a numeric PID cannot be reused before a forwarded signal.
 * Both start in the executor's process group (terminal mode: the runner's own
 * session). Whole-UID lease cleanup remains responsible for descendants which
 * later change their process group or session. */
static int spawn_sanitized_exec(const char *helper_path, char *const arguments[], bool terminal) {
    if (require_single_thread() != 0 || sanitize_mach_capabilities(false) != 0 ||
        require_single_thread() != 0) return fail("normalize inherited Mach capabilities");
    sigset_t forwarded, ignored, protected_signals;
    runner_signal_sets(terminal, &forwarded, &ignored, &protected_signals);
    sigset_t blocked = forwarded;
    sigaddset(&blocked, SIGCHLD);
    if (sigprocmask(SIG_BLOCK, &blocked, NULL) != 0) return fail("block spawn signals");
    struct sigaction action = {0};
    sigemptyset(&action.sa_mask);
    action.sa_handler = SIG_IGN;
    for (int signal_number = 1; signal_number < NSIG; ++signal_number) {
        if (sigismember(&ignored, signal_number) == 1 && sigaction(signal_number, &action, NULL) != 0)
            return fail("ignore terminal-generated signal");
    }
    action.sa_handler = record_parent_signal;
    for (int signal_number = 1; signal_number < NSIG; ++signal_number) {
        if (sigismember(&forwarded, signal_number) == 1 && sigaction(signal_number, &action, NULL) != 0)
            return fail("install parent signal handler");
    }
    if (sigaction(SIGCHLD, &action, NULL) != 0) return fail("retain child wait status");
    forwarded_signal = 0;
    sigset_t empty;
    sigemptyset(&empty);
    posix_spawnattr_t attributes;
    int spawn_error = posix_spawnattr_init(&attributes);
    if (spawn_error != 0) {
        errno = spawn_error;
        return fail("initialize helper spawn attributes");
    }
    spawn_error = posix_spawnattr_setsigdefault(&attributes, &protected_signals);
    if (spawn_error == 0) spawn_error = posix_spawnattr_setsigmask(&attributes, &empty);
    if (spawn_error == 0) spawn_error = posix_spawnattr_setflags(&attributes,
        POSIX_SPAWN_SETSIGDEF | POSIX_SPAWN_SETSIGMASK);
    posix_spawn_file_actions_t files;
    bool files_initialized = false;
    if (spawn_error == 0) {
        spawn_error = posix_spawn_file_actions_init(&files);
        files_initialized = spawn_error == 0;
    }
    /* XNU treats a same-descriptor dup2 spawn action as a no-op that keeps
     * FD_CLOEXEC (measured on 26.7.1/25G241), so the child would start without
     * the proof. The inherit action clears FD_CLOEXEC in the child only; the
     * parent's immutable proof remains close-on-exec. */
    if (spawn_error == 0) spawn_error = posix_spawn_file_actions_addinherit_np(&files, NATIVE_PROOF_FD);
    pid_t child = -1;
    if (spawn_error == 0) spawn_error = posix_spawn(&child, helper_path, &files,
        &attributes, arguments, environ);
    int files_error = files_initialized ? posix_spawn_file_actions_destroy(&files) : 0;
    int destroy_error = posix_spawnattr_destroy(&attributes);
    if (spawn_error != 0) {
        errno = spawn_error;
        return fail("spawn clean IPC namespace helper");
    }
    if (destroy_error != 0 || files_error != 0) {
        /* A child already exists. Retain ownership until waitpid reaps it;
         * returning early here would let an unsuccessful launch keep running. */
        errno = destroy_error != 0 ? destroy_error : files_error;
        (void)fail("release helper spawn attributes");
        (void)kill(child, SIGKILL);
    }
    int status;
    for (;;) {
        sig_atomic_t signal_number = forwarded_signal;
        forwarded_signal = 0;
        if (signal_number != 0 && kill(child, signal_number) != 0 && errno != ESRCH) {
            kill(child, SIGKILL);
        }
        /* A terminal workload can be stopped; it must still act on TERM or HUP. */
        if (signal_number != 0 && terminal) (void)kill(child, SIGCONT);
        pid_t waited = waitpid(child, &status, WNOHANG);
        if (waited == child) break;
        if (waited == 0) {
            /* SIGCHLD and forwarded signals stay blocked between inspection
             * and this atomic wait, preventing a lost termination wakeup. */
            sigsuspend(&empty);
            continue;
        }
        if (waited < 0 && errno == EINTR) continue;
        return fail("wait for inherited helper");
    }
    if (WIFEXITED(status)) return WEXITSTATUS(status);
    if (WIFSIGNALED(status)) {
        int signal_number = WTERMSIG(status);
        action.sa_handler = SIG_DFL;
        if (signal_number != SIGKILL && sigaction(signal_number, &action, NULL) != 0) return fail("restore child signal disposition");
        sigset_t signal_mask;
        sigemptyset(&signal_mask);
        sigaddset(&signal_mask, signal_number);
        if (sigprocmask(SIG_UNBLOCK, &signal_mask, NULL) != 0) return fail("restore child signal mask");
        raise(signal_number);
        _exit(128 + signal_number);
    }
    errno = ECHILD;
    return fail("decode inherited helper status");
}

static int resolve_bundled_executable(const char *name, char resolved[PATH_MAX]) {
    char executable[PATH_MAX];
    uint32_t executable_length = sizeof(executable);
    if (_NSGetExecutablePath(executable, &executable_length) != 0) {
        errno = ENAMETOOLONG;
        return fail("resolve bundled helper");
    }
    if (realpath(executable, resolved) == NULL) return fail("resolve signed app");
    char *separator = strrchr(resolved, '/');
    if (separator == NULL) { errno = EINVAL; return fail("resolve helper directory"); }
    separator[1] = '\0';
    if (strlcat(resolved, name, PATH_MAX) >= PATH_MAX) {
        errno = ENAMETOOLONG;
        return fail("resolve helper pathname");
    }
    return 0;
}

static int invoke_inheriting_helper(char **arguments, const char *mode, bool terminal) {
    char resolved[PATH_MAX];
    int result = resolve_bundled_executable("helper", resolved);
    if (result != 0) return result;
    arguments[0] = resolved;
    arguments[1] = (char *)mode;
    return spawn_sanitized_exec(resolved, arguments, terminal);
}

/* Qualification measures the profile's lookup denial before removing the
 * bootstrap capability. Only the installed, trusted probes may take this
 * path. No argument selects an executable or becomes a command to a shell. */
static int invoke_qualification_probe(int argc, char **arguments) {
    if (argc < 3) { errno = EINVAL; return fail("qualification arguments"); }
    const char *name;
    if (strcmp(arguments[1], "qualify-probe") == 0) name = "AssuranceProbe";
    else if (strcmp(arguments[1], "qualify-ls") == 0) name = "AssuranceLS";
    else if (strcmp(arguments[1], "qualify-capabilities") == 0) name = "AssuranceCapabilities";
    else { errno = EINVAL; return fail("qualification executable"); }
    char resolved[PATH_MAX];
    int result = resolve_bundled_executable(name, resolved);
    if (result != 0) return result;
    if (strcmp(name, "AssuranceCapabilities") == 0) {
        if (fcntl(NATIVE_PROOF_FD, F_SETFD, 0) != 0) return fail("inherit fixed capability proof");
    } else if (close_extra_descriptors() != 0) return fail("close qualification proof");
    arguments[1] = resolved;
    execv(resolved, &arguments[1]);
    return fail("exec fixed qualification probe");
}

static bool inside_directory(const char *path, const char *directory) {
    size_t length = strlen(directory);
    return strncmp(path, directory, length) == 0 &&
           (path[length] == '\0' || path[length] == '/');
}

/* Only the authenticated inheritance trampoline adds its sealed bundle's
 * tools to PATH, immediately before workload exec. The runner and trampoline
 * still receive the fixed platform PATH validated by sanitize_environment. */
static int install_workload_path(void) {
    char directory[PATH_MAX];
    if (resolve_bundled_executable("", directory) != 0) return -1;
    size_t length = strlen(directory);
    if (length == 0 || directory[length - 1] != '/') { errno = EINVAL; return -1; }
    directory[length - 1] = '\0';
    const char *baseline = getenv("PATH");
    if (baseline == NULL || (strcmp(baseline, SYSTEM_PATH) != 0 && strcmp(baseline, TOOLCHAIN_PATH) != 0)) {
        errno = EPERM;
        return -1;
    }
    char path[PATH_MAX + sizeof(TOOLCHAIN_PATH)];
    int written = snprintf(path, sizeof(path), "%s:%s", directory, baseline);
    if (written < 0 || (size_t)written >= sizeof(path)) { errno = ENAMETOOLONG; return -1; }
    return setenv("PATH", path, 1);
}

static int run_command(int argc, char **argv, bool inherited, bool terminal) {
    if (argc < 6 || strcmp(argv[2], "--workdir") != 0 || strcmp(argv[4], "--") != 0 ||
        argv[3][0] != '/' || argv[5][0] == '\0') {
        errno = EINVAL;
        return fail("exec arguments");
    }
    const char *home = getenv("HOME");
    char real_home[PATH_MAX];
    char real_workdir[PATH_MAX];
    if (home == NULL || home[0] != '/' || realpath(home, real_home) == NULL ||
        realpath(argv[3], real_workdir) == NULL) return fail("resolve app workdir");
    if (!inside_directory(real_workdir, real_home) || strcmp(real_home, "/") == 0) {
        errno = EPERM;
        return fail("app workdir admission");
    }
    if (!inherited) {
        return invoke_inheriting_helper(argv, terminal ? "inherited-exec-tty" : "inherited-exec", terminal);
    }
    if (chdir(real_workdir) != 0) return fail("enter app workdir");
    /* The workload never receives proof authority or any supervisor descriptor,
     * including descriptors above a subsequently lowered descriptor limit. */
    if (close_extra_descriptors() != 0) return fail("close workload descriptors");
    if (install_workload_path() != 0) return fail("install sealed workload tools");
    execvp(argv[5], &argv[5]);
    return fail("exec sandbox workload");
}

/* The executor selects the stdio contract by verb. The runner never infers a
 * terminal from whatever descriptors happen to be present. */
static bool exec_verb(const char *verb, bool *inherited, bool *terminal) {
    static const struct { const char *name; bool inherited; bool terminal; } verbs[] = {
        {"exec", false, false},
        {"inherited-exec", true, false},
        {"exec-tty", false, true},
        {"inherited-exec-tty", true, true},
    };
    for (size_t index = 0; index < sizeof(verbs) / sizeof(verbs[0]); ++index) {
        if (strcmp(verb, verbs[index].name) == 0) {
            *inherited = verbs[index].inherited;
            *terminal = verbs[index].terminal;
            return true;
        }
    }
    return false;
}
#endif

static int parse_number(const char *text, long minimum, long maximum, long *out) {
    char *end = NULL;
    errno = 0;
    long value = strtol(text, &end, 10);
    if (errno != 0 || text[0] == '\0' || end == NULL || *end != '\0' ||
        value < minimum || value > maximum) return -1;
    *out = value;
    return 0;
}

static bool valid_nonce(const char *nonce) {
    size_t length = strlen(nonce);
    if (length == 0 || length > MAX_NONCE) return false;
    for (size_t index = 0; index < length; ++index) {
        char c = nonce[index];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '-' || c == '_')) return false;
    }
    return true;
}

static bool parse_preflight(int argc, char **argv, struct preflight_options *options) {
    memset(options, 0, sizeof(*options));
    options->inherited_fd = -1;
    if (argc != 20) return false;
    for (int index = 2; index < argc; index += 2) {
        const char *key = argv[index];
        const char *value = argv[index + 1];
        if (strcmp(key, "--nonce") == 0 && options->nonce == NULL) options->nonce = value;
        else if (strcmp(key, "--container") == 0 && options->container == NULL) options->container = value;
        else if (strcmp(key, "--read-canary") == 0 && options->read_canary == NULL) options->read_canary = value;
        else if (strcmp(key, "--write-canary") == 0 && options->write_canary == NULL) options->write_canary = value;
        else {
            long number;
            if (strcmp(key, "--inherited-fd") == 0 && options->inherited_fd == -1) {
                if (parse_number(value, 3, INT_MAX, &number) != 0) return false;
                options->inherited_fd = (int)number;
                continue;
            }
            if (parse_number(value, 1, UINT16_MAX, &number) != 0) return false;
            uint16_t *port = NULL;
            if (strcmp(key, "--tcp4-port") == 0) port = &options->tcp4_port;
            else if (strcmp(key, "--tcp6-port") == 0) port = &options->tcp6_port;
            else if (strcmp(key, "--udp4-port") == 0) port = &options->udp4_port;
            else if (strcmp(key, "--udp6-port") == 0) port = &options->udp6_port;
            if (port == NULL || *port != 0) return false;
            *port = (uint16_t)number;
        }
    }
    return options->nonce != NULL && valid_nonce(options->nonce) && options->container != NULL &&
           options->container[0] == '/' && options->read_canary != NULL && options->read_canary[0] == '/' &&
           options->write_canary != NULL && options->write_canary[0] == '/' &&
           options->tcp4_port != 0 && options->tcp6_port != 0 &&
           options->udp4_port != 0 && options->udp6_port != 0 && options->inherited_fd >= 3;
}

static int read_canary(const char *path) {
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return errno;
    char byte;
    ssize_t count = read(fd, &byte, sizeof(byte));
    int result = count < 0 ? errno : 0;
    if (close(fd) != 0 && result == 0) result = EIO;
    return result;
}

static int write_canary(const char *path, const char *nonce) {
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) return errno;
    size_t size = strlen(nonce);
    ssize_t count = write(fd, nonce, size);
    /* Creating a file outside the container already violates the write rule.
     * A later write, close, or cleanup failure cannot turn that successful
     * creation into apparent App Sandbox denial. */
    int result = count == (ssize_t)size ? 0 : EIO;
    if (close(fd) != 0 && result == 0) result = EIO;
    if (unlink(path) != 0 && result == 0) result = EIO;
    return result;
}

static void container_canary(const struct preflight_options *options, struct preflight_result *result) {
    char path[PATH_MAX];
    int count = snprintf(path, sizeof(path), "%s/.openshell-preflight-%s", options->container, options->nonce);
    if (count < 0 || (size_t)count >= sizeof(path)) {
        result->container_write_errno = result->container_read_errno = ENAMETOOLONG;
        return;
    }
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) {
        result->container_write_errno = result->container_read_errno = errno;
        return;
    }
    size_t size = strlen(options->nonce);
    ssize_t written = write(fd, options->nonce, size);
    result->container_write_errno = written == (ssize_t)size ? 0 : (written < 0 ? errno : EIO);
    if (close(fd) != 0 && result->container_write_errno == 0) result->container_write_errno = errno;
    fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        result->container_read_errno = errno;
    } else {
        char bytes[MAX_NONCE + 1U];
        ssize_t received = read(fd, bytes, sizeof(bytes));
        result->container_read_errno = received == (ssize_t)size &&
                                      memcmp(bytes, options->nonce, size) == 0 ? 0 :
                                      (received < 0 ? errno : EIO);
        if (close(fd) != 0 && result->container_read_errno == 0) result->container_read_errno = errno;
    }
    if (unlink(path) != 0 && result->container_write_errno == 0) result->container_write_errno = errno;
}

/* Successful native controls must complete the echo exchange. TCP refusal and
 * a UDP send to an absent listener can never establish a passing control.
 * The sandboxed result only counts EPERM/EACCES as denial, not timeout or DNS
 * failure; the collector compares both processes against the same listeners. */
static int network_canary(int family, int type, uint16_t port, const char *nonce) {
    int fd = socket(family, type, 0);
    if (fd < 0) return errno;
    struct timeval timeout = {.tv_sec = 2, .tv_usec = 0};
    int no_sigpipe = 1;
    if (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) != 0 ||
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)) != 0 ||
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &no_sigpipe, sizeof(no_sigpipe)) != 0) {
        /* Socket-option rejection says nothing about whether connect/send is
         * permitted, so it must never count as network enforcement. */
        close(fd);
        return EIO;
    }
    struct sockaddr_storage address = {0};
    socklen_t address_length;
    if (family == AF_INET6) {
        struct sockaddr_in6 *v6 = (struct sockaddr_in6 *)&address;
        v6->sin6_len = sizeof(*v6);
        v6->sin6_family = AF_INET6;
        v6->sin6_port = htons(port);
        v6->sin6_addr = in6addr_loopback;
        address_length = sizeof(*v6);
    } else {
        struct sockaddr_in *v4 = (struct sockaddr_in *)&address;
        v4->sin_len = sizeof(*v4);
        v4->sin_family = AF_INET;
        v4->sin_port = htons(port);
        v4->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        address_length = sizeof(*v4);
    }
    if (connect(fd, (struct sockaddr *)&address, address_length) != 0) {
        int saved = errno;
        close(fd);
        return saved;
    }
    size_t size = strlen(nonce);
    ssize_t sent = send(fd, nonce, size, 0);
    if (sent != (ssize_t)size) {
        /* A successful TCP connect has already opened the disallowed network
         * path. Only UDP needs a send to establish whether outbound data is
         * permitted after its local connect operation. */
        int saved = sent < 0 && type == SOCK_DGRAM ? errno : EIO;
        close(fd);
        return saved;
    }
    char bytes[MAX_NONCE + 1U];
    size_t received = 0;
    while (received < size) {
        ssize_t count = recv(fd, bytes + received, size - received, 0);
        if (count <= 0) {
            int saved = count < 0 ? errno : EIO;
            if (saved == EPERM || saved == EACCES) saved = EIO;
            close(fd);
            return saved;
        }
        received += (size_t)count;
        if (type == SOCK_DGRAM) break;
    }
    int result = received == size && memcmp(bytes, nonce, size) == 0 ? 0 : EPROTO;
    close(fd);
    return result;
}

#ifndef APPSANDBOX_PREFLIGHT_CONTROL
static bool permission_denied(int error) {
    return error == EPERM || error == EACCES;
}
#endif

static int preflight(const struct preflight_options *options, const gid_t *groups, int group_count, pid_t launcher_pid) {
    struct preflight_result result = {0};
    if (close_extra_descriptors() != 0) return fail("close preflight descriptors");
    result.inherited_fd_errno = fcntl(options->inherited_fd, F_GETFD) == -1 ? errno : 0;
    container_canary(options, &result);
    result.read_canary_errno = read_canary(options->read_canary);
    result.write_canary_errno = write_canary(options->write_canary, options->nonce);
    result.tcp4_errno = network_canary(AF_INET, SOCK_STREAM, options->tcp4_port, options->nonce);
    result.tcp6_errno = network_canary(AF_INET6, SOCK_STREAM, options->tcp6_port, options->nonce);
    result.udp4_errno = network_canary(AF_INET, SOCK_DGRAM, options->udp4_port, options->nonce);
    result.udp6_errno = network_canary(AF_INET6, SOCK_DGRAM, options->udp6_port, options->nonce);
    printf("{\"version\":1,\"nonce\":\"%s\",\"pid\":%d,\"launcher_pid\":%d,\"uid\":%u,\"euid\":%u,"
           "\"gid\":%u,\"egid\":%u,\"groups\":[", options->nonce, getpid(), launcher_pid, getuid(), geteuid(), getgid(), getegid());
    for (int index = 0; index < group_count; ++index) printf("%s%u", index == 0 ? "" : ",", groups[index]);
    printf("],\"container_write_errno\":%d,\"container_read_errno\":%d,\"read_canary_errno\":%d,"
           "\"write_canary_errno\":%d,\"tcp4_errno\":%d,\"tcp6_errno\":%d,"
           "\"udp4_errno\":%d,\"udp6_errno\":%d,\"inherited_fd_errno\":%d}\n",
           result.container_write_errno, result.container_read_errno, result.read_canary_errno,
           result.write_canary_errno, result.tcp4_errno, result.tcp6_errno,
           result.udp4_errno, result.udp6_errno, result.inherited_fd_errno);
    bool common = result.container_write_errno == 0 && result.container_read_errno == 0 &&
                  result.inherited_fd_errno == EBADF;
#ifdef APPSANDBOX_PREFLIGHT_CONTROL
    bool restrictions = result.read_canary_errno == 0 && result.write_canary_errno == 0 &&
                        result.tcp4_errno == 0 && result.tcp6_errno == 0 &&
                        result.udp4_errno == 0 && result.udp6_errno == 0;
#else
    bool restrictions = permission_denied(result.read_canary_errno) && permission_denied(result.write_canary_errno) &&
                        permission_denied(result.tcp4_errno) && permission_denied(result.tcp6_errno) &&
                        permission_denied(result.udp4_errno) && permission_denied(result.udp6_errno);
#endif
    return common && restrictions ? 0 : 77;
}

int main(int argc, char **argv) {
    gid_t *groups = NULL;
    int group_count = 0;
    if (!dedicated_identity(&groups, &group_count)) return fail("dedicated identity");
#ifndef APPSANDBOX_PREFLIGHT_CONTROL
    bool inherited = false;
    bool terminal = false;
    bool exec_mode = argc >= 2 && exec_verb(argv[1], &inherited, &terminal);
    if (!exec_mode) inherited = argc >= 2 && strcmp(argv[1], "inherited-preflight") == 0;
    const char *strict_check = NULL;
    if (terminal && require_terminal_stdio(inherited) != 0) strict_check = "validate strict launch state: terminal stdio";
    else if (!terminal && require_pipe_stdio() != 0) strict_check = "validate strict launch state: pipe stdio";
    else if (require_single_thread() != 0) strict_check = "validate strict launch state: single thread";
    else if (validate_native_launch_proof(inherited ? NATIVE_PROOF_INHERIT : NATIVE_PROOF_RUNNER) != 0)
        strict_check = "validate strict launch state: launch proof";
    else if (sanitize_environment() != 0) strict_check = "validate strict launch state: environment";
    else if (close_untrusted_descriptors() != 0) strict_check = "validate strict launch state: descriptors";
    else if (inherited && sanitize_mach_capabilities(true) != 0)
        strict_check = "validate strict launch state: Mach capabilities";
    if (strict_check != NULL) {
        int saved = errno;
        free(groups);
        fprintf(stderr, "appsandbox runner: launch proof stage: %s (pid=%d ppid=%d proof_supervisor_pid=%u)\n",
                native_proof_stage, (int)getpid(), (int)getppid(),
                native_proof_u32(native_launch_proof.bytes, NATIVE_PROOF_SUPERVISOR_PID));
        errno = saved;
        return fail(strict_check);
    }
    if (exec_mode) {
        free(groups);
        return run_command(argc, argv, inherited, terminal);
    }
    if (argc >= 2 && (strcmp(argv[1], "qualify-probe") == 0 || strcmp(argv[1], "qualify-ls") == 0 ||
                      strcmp(argv[1], "qualify-capabilities") == 0)) {
        free(groups);
        return invoke_qualification_probe(argc, argv);
    }
    if (argc >= 2 && strcmp(argv[1], "preflight") == 0) {
        free(groups);
        return invoke_inheriting_helper(argv, "inherited-preflight", false);
    }
#endif
    struct preflight_options options;
    if (argc >= 2 && (strcmp(argv[1], "preflight") == 0 || strcmp(argv[1], "inherited-preflight") == 0) && parse_preflight(argc, argv, &options)) {
        pid_t launcher_pid = strcmp(argv[1], "inherited-preflight") == 0 ? getppid() : getpid();
        int result = preflight(&options, groups, group_count, launcher_pid);
        free(groups);
        return result;
    }
    free(groups);
    errno = EINVAL;
    return fail("command arguments");
}
