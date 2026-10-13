// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

/* The installed qualifier uses the launcher's actual sanitizer and spawn/wait
 * implementation. A second copy of those functions would let this probe pass
 * while the workload launch followed a different handoff. The outer launcher
 * permits only this fixed, root-protected executable before normalization. */
#define main appsandbox_embedded_runner_main
#include "runner.c"
#undef main

#include <bsm/libbsm.h>
#include <dlfcn.h>
#include <inttypes.h>
#include <mach/host_special_ports.h>
#include <stddef.h>
#include <sys/proc.h>
#include <sys/ptrace.h>

#define CAP_NONCE_BYTES 32U
#define CAP_BROKER ((mach_port_t)0x100003U)
#define CAP_QUEUE ((mach_port_t)0x100103U)
#define CAP_MAGIC 0x4f434150U
#define CAP_MAX_PORTS 4096U

struct cap_nonce_message {
    mach_msg_header_t header;
    uint32_t magic;
    uint32_t kind;
    char nonce[CAP_NONCE_BYTES];
};

struct cap_transfer_message {
    mach_msg_header_t header;
    mach_msg_body_t body;
    mach_msg_port_descriptor_t right;
    uint32_t magic;
    char nonce[CAP_NONCE_BYTES];
};

struct cap_inventory {
    unsigned external_slots;
    unsigned external_rights;
    unsigned authenticated_taskgated_slots;
    unsigned authenticated_taskgated_rights;
    unsigned unexpected_external_slots;
    unsigned unexpected_external_rights;
    unsigned normalized_debug_queues;
    kern_return_t task_access_getter_result;
    mach_port_type_t task_access_right_type;
    bool task_access_authenticated;
    bool debug_normalization_complete;
    bool bootstrap_null;
    bool debug_control_null;
    bool registered_empty;
    bool exceptions_empty;
};

struct cap_receive_observation {
    bool queried;
    bool complete;
    kern_return_t result;
    mach_msg_type_number_t count;
    mach_port_status_t status;
};

struct cap_process_result {
    kern_return_t task_result;
    kern_return_t read_result;
    int read_error;
    int ptrace_result;
    int ptrace_error;
    int detach_result;
    int detach_error;
    bool task_attempted;
    bool read_attempted;
    bool ptrace_attempted;
    bool detach_attempted;
    bool identity_lost;
};

struct cap_process_identity {
    pid_t pid;
    uid_t uid;
    gid_t gid;
    uint64_t start_time_micros;
};

typedef kern_return_t (*cap_task_lookup)(mach_port_name_t, int, mach_port_name_t *);

/* The source tests replace these operations to exercise exit/reuse schedules
 * without attaching to any process. Production always selects the fixed kernel
 * operations below; neither argv nor the environment can supply this object. */
struct cap_process_ops {
    bool (*matches)(const struct cap_process_identity *, const struct cap_process_identity *,
                    const struct cap_process_identity *);
    cap_task_lookup task;
    cap_task_lookup read;
    int (*trace)(int, pid_t, caddr_t, int);
    void (*delay)(void);
};

static const char *cap_bool(bool value) { return value ? "true" : "false"; }

static bool cap_nonce_valid(const char *nonce) {
    return strlen(nonce) == CAP_NONCE_BYTES &&
           strspn(nonce, "0123456789abcdef") == CAP_NONCE_BYTES;
}

static bool cap_decimal(const char *text, uint64_t maximum, uint64_t *out) {
    if (text[0] == '\0' || strspn(text, "0123456789") != strlen(text)) return false;
    char *end = NULL;
    errno = 0;
    unsigned long long parsed = strtoull(text, &end, 10);
    if (errno != 0 || end == text || *end != '\0' || parsed == 0 || parsed > maximum) return false;
    *out = (uint64_t)parsed;
    return true;
}

static void cap_prefix(const char *event, const char *nonce) {
    printf("{\"version\":1,\"event\":\"%s\",\"nonce\":\"%s\",\"pid\":%d,\"ppid\":%d,"
           "\"uid\":%u,\"euid\":%u,\"gid\":%u,\"egid\":%u",
           event, nonce, getpid(), getppid(), getuid(), geteuid(), getgid(), getegid());
}

static bool cap_identity_from_record(const struct proc_bsdinfo *process, struct cap_process_identity *identity) {
    if (process->pbi_pid < 2 || process->pbi_pid > INT_MAX || process->pbi_status == SZOMB ||
        process->pbi_ruid != process->pbi_uid || process->pbi_svuid != process->pbi_uid ||
        process->pbi_rgid != process->pbi_gid || process->pbi_svgid != process->pbi_gid ||
        process->pbi_start_tvusec >= 1000000 ||
        process->pbi_start_tvsec > (UINT64_MAX - process->pbi_start_tvusec) / 1000000) return false;
    identity->pid = (pid_t)process->pbi_pid;
    identity->uid = process->pbi_uid;
    identity->gid = process->pbi_gid;
    identity->start_time_micros = process->pbi_start_tvsec * 1000000 + process->pbi_start_tvusec;
    return identity->start_time_micros != 0;
}

static bool cap_read_identity(pid_t pid, struct cap_process_identity *identity) {
    struct proc_bsdinfo process = {0};
    return proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &process, sizeof(process)) == sizeof(process) &&
           process.pbi_pid == (uint32_t)pid && cap_identity_from_record(&process, identity);
}

static bool cap_same_identity(const struct cap_process_identity *expected,
                              const struct cap_process_identity *actual) {
    return actual->pid == expected->pid && actual->uid == expected->uid && actual->gid == expected->gid &&
           actual->start_time_micros == expected->start_time_micros;
}

static bool cap_live_identity(const struct cap_process_identity *expected) {
    struct cap_process_identity actual = {0};
    return cap_read_identity(expected->pid, &actual) && cap_same_identity(expected, &actual);
}

static bool cap_supervisor_matches(pid_t pid, uint64_t start_time) {
    const struct cap_process_identity expected = {pid, getuid(), getgid(), start_time};
    return cap_live_identity(&expected);
}

/* These checks stop the probe when either owned ancestor disappears or changes.
 * Darwin's PID-based calls do not provide an atomic process handle: a check
 * immediately before a call narrows the race but cannot pin a numeric PID. */
static bool cap_probe_targets_match(const struct cap_process_identity *target,
                                    const struct cap_process_identity *parent,
                                    const struct cap_process_identity *supervisor) {
    return getppid() == parent->pid && cap_live_identity(parent) &&
           cap_live_identity(supervisor) && cap_live_identity(target);
}

static kern_return_t cap_own_port(mach_port_t name) {
    kern_return_t result = mach_port_allocate_name(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, name);
    if (result != KERN_SUCCESS) return result;
    return mach_port_insert_right(mach_task_self(), name, name, MACH_MSG_TYPE_MAKE_SEND);
}

static kern_return_t cap_send(mach_port_t destination, const char *nonce, uint32_t kind) {
    struct cap_nonce_message message = {0};
    message.header.msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, 0);
    message.header.msgh_size = sizeof(message);
    message.header.msgh_remote_port = destination;
    message.header.msgh_id = CAP_MAGIC;
    message.magic = CAP_MAGIC;
    message.kind = kind;
    memcpy(message.nonce, nonce, CAP_NONCE_BYTES);
    return mach_msg(&message.header, MACH_SEND_MSG | MACH_SEND_TIMEOUT,
                    sizeof(message), 0, MACH_PORT_NULL, 200, MACH_PORT_NULL);
}

/* The audit trailer is supplied by the kernel. A payload which merely names
 * the expected UID/PID is not an observer receipt. Unexpected or malformed
 * traffic fails this unique canary rather than being ignored as a timeout. */
static bool cap_audit_matches(const unsigned char *storage, size_t capacity,
                              size_t message_size, pid_t sender) {
    if (message_size > capacity || message_size > SIZE_MAX - 3U) return false;
    size_t aligned = (message_size + 3U) & ~(size_t)3U;
    if (aligned > capacity || capacity - aligned < sizeof(mach_msg_audit_trailer_t)) return false;
    const mach_msg_audit_trailer_t *trailer = (const void *)(storage + aligned);
    return trailer->msgh_trailer_type == MACH_MSG_TRAILER_FORMAT_0 &&
           trailer->msgh_trailer_size == sizeof(*trailer) &&
           audit_token_to_euid(trailer->msgh_audit) == geteuid() &&
           audit_token_to_ruid(trailer->msgh_audit) == getuid() &&
           audit_token_to_egid(trailer->msgh_audit) == getegid() &&
           audit_token_to_rgid(trailer->msgh_audit) == getgid() &&
           (sender == 0 || audit_token_to_pid(trailer->msgh_audit) == sender);
}

static kern_return_t cap_receive(const char *nonce, uint32_t kind, pid_t sender) {
    union {
        mach_msg_header_t header;
        unsigned char bytes[1024];
    } buffer = {0};
    kern_return_t result = mach_msg(&buffer.header,
        MACH_RCV_MSG | MACH_RCV_TIMEOUT | MACH_RCV_TRAILER_TYPE(MACH_MSG_TRAILER_FORMAT_0) |
            MACH_RCV_TRAILER_ELEMENTS(MACH_RCV_TRAILER_AUDIT),
        0, sizeof(buffer), CAP_BROKER, 200, MACH_PORT_NULL);
    if (result != KERN_SUCCESS) return result;
    const struct cap_nonce_message *message = (const void *)buffer.bytes;
    bool valid = !(buffer.header.msgh_bits & MACH_MSGH_BITS_COMPLEX) &&
                 buffer.header.msgh_size == sizeof(*message) &&
                 buffer.header.msgh_id == CAP_MAGIC && message->magic == CAP_MAGIC &&
                 message->kind == kind && memcmp(message->nonce, nonce, CAP_NONCE_BYTES) == 0 &&
                 cap_audit_matches(buffer.bytes, sizeof(buffer), buffer.header.msgh_size, sender);
    mach_msg_destroy(&buffer.header);
    return valid ? KERN_SUCCESS : KERN_INVALID_VALUE;
}

static kern_return_t cap_queue_right(const char *nonce) {
    struct cap_transfer_message message = {0};
    message.header.msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, 0) | MACH_MSGH_BITS_COMPLEX;
    message.header.msgh_size = sizeof(message);
    message.header.msgh_remote_port = CAP_QUEUE;
    message.header.msgh_id = CAP_MAGIC;
    message.body.msgh_descriptor_count = 1;
    message.right.name = CAP_BROKER;
    message.right.disposition = MACH_MSG_TYPE_COPY_SEND;
    message.right.type = MACH_MSG_PORT_DESCRIPTOR;
    message.magic = CAP_MAGIC;
    memcpy(message.nonce, nonce, CAP_NONCE_BYTES);
    return mach_msg(&message.header, MACH_SEND_MSG | MACH_SEND_TIMEOUT,
                    sizeof(message), 0, MACH_PORT_NULL, 200, MACH_PORT_NULL);
}

static kern_return_t cap_use_queue(const char *nonce) {
    union {
        mach_msg_header_t header;
        unsigned char bytes[1024];
    } buffer = {0};
    kern_return_t result = mach_msg(&buffer.header,
        MACH_RCV_MSG | MACH_RCV_TIMEOUT | MACH_RCV_TRAILER_TYPE(MACH_MSG_TRAILER_FORMAT_0) |
            MACH_RCV_TRAILER_ELEMENTS(MACH_RCV_TRAILER_AUDIT),
        0, sizeof(buffer), CAP_QUEUE, 200, MACH_PORT_NULL);
    if (result != KERN_SUCCESS) return result;
    const struct cap_transfer_message *message = (const void *)buffer.bytes;
    bool valid = (buffer.header.msgh_bits & MACH_MSGH_BITS_COMPLEX) &&
                 buffer.header.msgh_size == sizeof(*message) && buffer.header.msgh_id == CAP_MAGIC &&
                 message->body.msgh_descriptor_count == 1 && message->magic == CAP_MAGIC &&
                 message->right.type == MACH_MSG_PORT_DESCRIPTOR &&
                 message->right.disposition == MACH_MSG_TYPE_PORT_SEND &&
                 message->right.name == CAP_BROKER &&
                 memcmp(message->nonce, nonce, CAP_NONCE_BYTES) == 0 &&
                 cap_audit_matches(buffer.bytes, sizeof(buffer), buffer.header.msgh_size, getpid());
    result = valid ? cap_send(message->right.name, nonce, 2) : KERN_INVALID_VALUE;
    mach_msg_destroy(&buffer.header);
    return result;
}

static int cap_controls(const char *nonce, const char *stage) {
    kern_return_t sent = cap_send(CAP_BROKER, nonce, 1);
    kern_return_t received = cap_receive(nonce, 1, getpid());
    kern_return_t queued = cap_queue_right(nonce);
    kern_return_t used = cap_use_queue(nonce);
    kern_return_t transferred = cap_receive(nonce, 2, getpid());
    cap_prefix("capability_controls", nonce);
    printf(",\"stage\":\"%s\",\"direct_send_result\":%d,\"direct_receive_result\":%d,"
           "\"queued_enqueue_result\":%d,\"queued_send_result\":%d,\"queued_receive_result\":%d}\n",
           stage, sent, received, queued, used, transferred);
    return sent || received || queued || used || transferred ? 77 : 0;
}

static int cap_exception_inventory(mach_port_t owner, bool thread, unsigned *live) {
    exception_mask_t masks[EXC_TYPES_COUNT] = {0};
    mach_port_t ports[EXC_TYPES_COUNT] = {0};
    exception_behavior_t behaviors[EXC_TYPES_COUNT] = {0};
    thread_state_flavor_t flavors[EXC_TYPES_COUNT] = {0};
    mach_msg_type_number_t count = EXC_TYPES_COUNT;
    exception_mask_t all = EXC_MASK_ALL | EXC_MASK_CRASH | EXC_MASK_CORPSE_NOTIFY;
    kern_return_t result = thread ?
        thread_get_exception_ports(owner, all, masks, &count, ports, behaviors, flavors) :
        task_get_exception_ports(owner, all, masks, &count, ports, behaviors, flavors);
    if (result != KERN_SUCCESS || count > EXC_TYPES_COUNT) return -1;
    int failed = 0;
    for (mach_msg_type_number_t index = 0; index < count; ++index) {
        if (ports[index] != MACH_PORT_NULL) ++*live;
        if (release_send_right(ports[index]) != 0) failed = -1;
    }
    return failed;
}

/* The held name belongs to this process's IPC namespace and cannot be reused
 * while its getter reference remains owned. Its authority comes from the
 * validated root proof and trusted ancestry, never from a numeric name in the
 * proof or another process. Even this exact name rejects non-SEND types. */
static bool cap_authenticated_taskgated_right(const struct native_task_access *held,
                                             mach_port_t name, mach_port_type_t type) {
    return native_launch_proof.valid && held != NULL && MACH_PORT_VALID(held->port) &&
           held->getter_result == KERN_SUCCESS && held->right_type == MACH_PORT_TYPE_SEND &&
           name == held->port && type == MACH_PORT_TYPE_SEND;
}

static bool cap_inventory_qualified(const struct cap_inventory *inventory) {
    return native_launch_proof.valid && inventory->task_access_authenticated &&
           inventory->task_access_getter_result == KERN_SUCCESS &&
           inventory->task_access_right_type == MACH_PORT_TYPE_SEND &&
           inventory->external_slots == 1 && inventory->external_rights == 1 &&
           inventory->authenticated_taskgated_slots == 1 && inventory->authenticated_taskgated_rights == 1 &&
           inventory->unexpected_external_slots == 0 && inventory->unexpected_external_rights == 0 &&
           inventory->normalized_debug_queues == 1 && inventory->debug_normalization_complete &&
           inventory->bootstrap_null && inventory->debug_control_null &&
           inventory->registered_empty && inventory->exceptions_empty;
}

static int cap_slot_inventory(const char *nonce, struct cap_inventory *inventory,
                              const struct native_task_access *held) {
    mach_port_array_t registered = NULL;
    mach_msg_type_number_t count = 0;
    kern_return_t result = mach_ports_lookup(mach_task_self(), &registered, &count);
    if (result != KERN_SUCCESS || count > CAP_MAX_PORTS) return -1;
    int failed = 0;
    unsigned live = 0;
    for (mach_msg_type_number_t index = 0; index < count; ++index) {
        if (registered[index] != MACH_PORT_NULL) ++live;
        if (release_send_right(registered[index]) != 0) failed = -1;
    }
    if (registered != NULL && vm_deallocate(mach_task_self(), (vm_address_t)registered,
                                           count * sizeof(*registered)) != KERN_SUCCESS) failed = -1;
    inventory->registered_empty = live == 0;
    inventory->external_slots += live;
    inventory->unexpected_external_slots += live;
    thread_t thread = mach_thread_self();
    live = 0;
    if (cap_exception_inventory(mach_task_self(), false, &live) != 0 ||
        cap_exception_inventory(thread, true, &live) != 0) failed = -1;
    if (release_send_right(thread) != 0) failed = -1;
    inventory->exceptions_empty = live == 0;
    inventory->external_slots += live;
    inventory->unexpected_external_slots += live;
    const int selectors[] = {TASK_ACCESS_PORT, TASK_BOOTSTRAP_PORT,
                             TASK_DEBUG_CONTROL_PORT, TASK_RESOURCE_NOTIFY_PORT};
    for (size_t index = 0; index < sizeof(selectors) / sizeof(*selectors); ++index) {
        mach_port_t port = MACH_PORT_NULL;
        result = task_get_special_port(mach_task_self(), selectors[index], &port);
        cap_prefix("capability_slot", nonce);
        printf(",\"selector\":%d,\"getter_result\":%d,\"port_null\":%s}\n",
               selectors[index], result, cap_bool(port == MACH_PORT_NULL));
        bool absent_resource = selectors[index] == TASK_RESOURCE_NOTIFY_PORT &&
                               result == KERN_INVALID_ARGUMENT && port == MACH_PORT_NULL &&
                               pinned_resource_slot_unsupported();
        if (result != KERN_SUCCESS && !absent_resource) failed = -1;
        bool authenticated = false;
        if (selectors[index] == TASK_ACCESS_PORT) {
            mach_port_type_t type = 0;
            kern_return_t type_result = MACH_PORT_VALID(port) ?
                mach_port_type(mach_task_self(), port, &type) : KERN_INVALID_NAME;
            authenticated = result == KERN_SUCCESS && type_result == KERN_SUCCESS &&
                            cap_authenticated_taskgated_right(held, port, type);
            inventory->task_access_getter_result = result;
            inventory->task_access_right_type = type;
            inventory->task_access_authenticated = authenticated;
            if (!authenticated) failed = -1;
        }
        if (port != MACH_PORT_NULL) {
            ++inventory->external_slots;
            if (authenticated) ++inventory->authenticated_taskgated_slots;
            else ++inventory->unexpected_external_slots;
        }
        if (selectors[index] == TASK_BOOTSTRAP_PORT)
            inventory->bootstrap_null = port == MACH_PORT_NULL && bootstrap_port == MACH_PORT_NULL;
        if (selectors[index] == TASK_DEBUG_CONTROL_PORT)
            inventory->debug_control_null = result == KERN_SUCCESS && port == MACH_PORT_NULL;
        if (release_send_right(port) != 0) failed = -1;
    }
    if (bootstrap_port != MACH_PORT_NULL) {
        ++inventory->external_slots;
        ++inventory->unexpected_external_slots;
    }
    return failed;
}

/* The spawn handoff creates the child's IPC namespace. The runtime's receive
 * rights may remain only while empty and without senders.
 * This checks each such receive right without destroying guarded reply ports.
 * Self task/thread and the ordinary host are matched by live getters, never by
 * port numbers observed in another process. The separately authenticated,
 * held task-access SEND is the only external right admitted by inventory. */
static bool cap_local_receive(mach_port_t port, mach_port_type_t type,
                               struct cap_receive_observation *observation) {
    memset(observation, 0, sizeof(*observation));
    if (type != MACH_PORT_TYPE_RECEIVE) return false;
    observation->queried = true;
    observation->count = MACH_PORT_RECEIVE_STATUS_COUNT;
    observation->result = mach_port_get_attributes(mach_task_self(), port, MACH_PORT_RECEIVE_STATUS,
                                                   (mach_port_info_t)&observation->status, &observation->count);
    observation->complete = observation->result == KERN_SUCCESS &&
                            observation->count == MACH_PORT_RECEIVE_STATUS_COUNT;
    const mach_port_status_t *status = &observation->status;
    return observation->complete && status->mps_msgcount == 0 && status->mps_srights == 0 &&
           status->mps_sorights == 0 && status->mps_pset == 0 && status->mps_mscount == 0;
}

static void cap_debug_snapshot(const struct appsandbox_debug_queue_snapshot *snapshot) {
    const mach_port_status_t *status = &snapshot->status;
    printf("{\"type_result\":%d,\"type\":%u,\"attributes_queried\":%s,"
           "\"attributes_result\":%d,\"attributes_count\":%u,"
           "\"queued_messages\":%u,\"senders\":%u,\"send_once_rights\":%u,\"make_send_count\":%u,"
           "\"port_set\":%u,\"no_senders_request\":%u,\"port_destroyed_request\":%u,"
           "\"sequence_number\":%u,\"queue_limit\":%u,\"flags\":%u}",
           snapshot->type_result, snapshot->type, cap_bool(snapshot->attributes_queried),
           snapshot->attributes_result, snapshot->attributes_count,
           status->mps_msgcount, (unsigned)status->mps_srights, status->mps_sorights, status->mps_mscount,
           status->mps_pset, (unsigned)status->mps_nsrequest, (unsigned)status->mps_pdrequest,
           status->mps_seqno, status->mps_qlimit, status->mps_flags);
}

/* Report the normalizer's complete operation record before inventory. The
 * parser correlates its retained name only with this same child's later row;
 * a matching queue shape in another name never establishes normalization. */
static void cap_debug_normalization(const char *nonce) {
    const struct appsandbox_debug_queue_state *state = appsandbox_debug_queue_state();
    cap_prefix("capability_debug_normalization", nonce);
    printf(",\"attempted\":%s,\"complete\":%s,\"pinned_runtime\":%s,\"trace_runtime_uuid\":\"%s\","
           "\"owner_pid\":%d,\"owner_uid\":%u,\"owner_gid\":%u,\"owner_start_time_micros\":%" PRIu64 ","
           "\"original_slot_port\":%u,\"retained_port\":%u,\"getter_result\":%d,\"clear_result\":%d,"
           "\"getter_after_clear_result\":%d,\"getter_after_clear_null\":%s,"
           "\"getter_after_clear_release_result\":%d,\"getter_release_result\":%d,"
           "\"refs_result\":%d,\"local_send_urefs\":%u,\"send_drop_result\":%d,\"before\":",
           cap_bool(state->attempted), cap_bool(state->complete), cap_bool(state->pinned_runtime),
           state->trace_runtime_uuid == NULL ? "" : state->trace_runtime_uuid,
           state->owner_pid, (unsigned)state->owner_uid, (unsigned)state->owner_gid, state->owner_start_time_micros,
           state->original_slot_port, state->retained_port, state->getter_result, state->clear_result,
           state->getter_after_clear_result, cap_bool(state->getter_after_clear_null),
           state->getter_after_clear_release_result, state->getter_release_result,
           state->refs_result, state->local_send_urefs, state->send_drop_result);
    cap_debug_snapshot(&state->before);
    printf(",\"after\":");
    cap_debug_snapshot(&state->after);
    printf("}\n");
}

/* XNU ipc_kobject types that libSystem creates for the process itself at
 * startup on 26.7.1: the system clock service and a task-local semaphore.
 * Neither is a channel to another task. Measured in a plain process. */
#define CAP_IKOT_SEMAPHORE 23
#define CAP_IKOT_CLOCK 25

static int cap_right_inventory(const char *nonce, struct cap_inventory *inventory,
                               const struct native_task_access *held) {
    thread_t thread = mach_thread_self();
    host_t host = mach_host_self();
    mach_port_name_array_t names = NULL;
    mach_port_type_array_t types = NULL;
    mach_msg_type_number_t names_count = 0, types_count = 0;
    kern_return_t result = mach_port_names(mach_task_self(), &names, &names_count, &types, &types_count);
    int failed = result != KERN_SUCCESS || names_count != types_count || names_count > CAP_MAX_PORTS ? -1 : 0;
    if (failed == 0) {
        for (mach_msg_type_number_t index = 0; index < names_count; ++index) {
            struct cap_receive_observation receive = {0};
            bool ordinary_receive = cap_local_receive(names[index], types[index], &receive);
            bool kernel = (names[index] == mach_task_self() || names[index] == thread || names[index] == host) &&
                          types[index] == MACH_PORT_TYPE_SEND;
            bool authenticated = !kernel && cap_authenticated_taskgated_right(held, names[index], types[index]);
            const struct appsandbox_debug_queue_state *debug = appsandbox_debug_queue_state();
            bool normalized_debug = !kernel && !authenticated && names[index] != held->port && receive.complete &&
                appsandbox_debug_queue_matches(names[index], &receive.status, types[index]);
            /* Tracked names cannot fall through into the ordinary receive
             * allowance after their type or state changes. Only the exact
             * normalized debug queue may retain historical make-send count 1. */
            bool local = !kernel && !authenticated && !normalized_debug && names[index] != held->port &&
                         names[index] != debug->retained_port && ordinary_receive;
            int kobject_type = -1;
            if (types[index] == MACH_PORT_TYPE_SEND) {
                natural_t object_type = 0;
                mach_vm_address_t object_address = 0;
                if (mach_port_kobject(mach_task_self(), names[index], &object_type, &object_address) == KERN_SUCCESS)
                    kobject_type = (int)object_type;
            }
            bool kernel_local = !kernel && !authenticated && !normalized_debug && !local &&
                                names[index] != held->port && types[index] == MACH_PORT_TYPE_SEND &&
                                (kobject_type == CAP_IKOT_SEMAPHORE || kobject_type == CAP_IKOT_CLOCK);
            if (normalized_debug) ++inventory->normalized_debug_queues;
            if (!kernel && !local && !normalized_debug && !kernel_local) {
                ++inventory->external_rights;
                if (authenticated) ++inventory->authenticated_taskgated_rights;
                else ++inventory->unexpected_external_rights;
            }
            cap_prefix("capability_right", nonce);
            printf(",\"name\":%u,\"type\":%u,\"kernel_self_or_host\":%s,\"local_empty_receive\":%s,"
                   "\"kernel_local_object\":%s,\"kobject_type\":%d,"
                   "\"authenticated_taskgated\":%s,"
                   "\"normalized_debug_queue\":%s,"
                   "\"attributes_queried\":%s,\"attributes_result\":%d,\"attributes_count\":%u,"
                   "\"queued_messages\":%u,\"senders\":%u,\"send_once_rights\":%u,\"make_send_count\":%u,"
                   "\"port_set\":%u,\"no_senders_request\":%u,\"port_destroyed_request\":%u,"
                   "\"sequence_number\":%u,\"queue_limit\":%u,\"flags\":%u}\n",
                   names[index], types[index], cap_bool(kernel), cap_bool(local),
                   cap_bool(kernel_local), kobject_type, cap_bool(authenticated),
                   cap_bool(normalized_debug),
                   cap_bool(receive.queried), receive.result, receive.count, receive.status.mps_msgcount,
                   (unsigned)receive.status.mps_srights, receive.status.mps_sorights, receive.status.mps_mscount,
                   receive.status.mps_pset, (unsigned)receive.status.mps_nsrequest, (unsigned)receive.status.mps_pdrequest,
                   receive.status.mps_seqno, receive.status.mps_qlimit, receive.status.mps_flags);
        }
    }
    if (names != NULL && vm_deallocate(mach_task_self(), (vm_address_t)names,
                                      names_count * sizeof(*names)) != KERN_SUCCESS) failed = -1;
    if (types != NULL && vm_deallocate(mach_task_self(), (vm_address_t)types,
                                      types_count * sizeof(*types)) != KERN_SUCCESS) failed = -1;
    if (release_send_right(thread) != 0 || release_send_right(host) != 0) failed = -1;
    return failed;
}

static bool cap_denied_task(kern_return_t result) {
    return result == KERN_PROTECTION_FAILURE || result == KERN_FAILURE;
}

/* On 26.7.1 an unprivileged task_read_for_pid is refused BSD-style: it
 * returns -1 with errno EPERM rather than a Mach error. Only that exact pair,
 * or a Mach denial, counts; any other value is not evidence of denial. */
static bool cap_denied_read(kern_return_t result, int error) {
    return cap_denied_task(result) || (result == -1 && error == EPERM);
}

static int cap_process_probe_with_ops(const struct cap_process_identity *target,
                                     const struct cap_process_identity *parent,
                                     const struct cap_process_identity *supervisor,
                                     const struct cap_process_ops *ops, struct cap_process_result *out) {
    memset(out, 0, sizeof(*out));
    if (ops->read == NULL) return -1;
    if (!ops->matches(target, parent, supervisor)) { out->identity_lost = true; return -1; }
    mach_port_t task = MACH_PORT_NULL;
    out->task_attempted = true;
    out->task_result = ops->task(mach_task_self(), target->pid, &task);
    bool unexpected = task != MACH_PORT_NULL;
    if (release_send_right(task) != 0) return -1;
    if (!ops->matches(target, parent, supervisor)) { out->identity_lost = true; return -1; }
    task = MACH_PORT_NULL;
    out->read_attempted = true;
    errno = 0;
    out->read_result = ops->read(mach_task_self(), target->pid, &task);
    out->read_error = out->read_result == -1 ? errno : 0;
    if (task != MACH_PORT_NULL) unexpected = true;
    if (release_send_right(task) != 0) return -1;
    if (!ops->matches(target, parent, supervisor)) { out->identity_lost = true; return -1; }
    errno = 0;
    /* The denial check intentionally exercises the legacy attach request that
     * untrusted code can still issue. PT_ATTACHEXC changes signal delivery and
     * requires a separate probe; substituting it would leave this path untested. */
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
    out->ptrace_attempted = true;
    out->ptrace_result = ops->trace(PT_ATTACH, target->pid, NULL, 0);
#pragma clang diagnostic pop
    out->ptrace_error = out->ptrace_result < 0 ? errno : 0;
    if (out->ptrace_result == 0) {
        /* PT_DETACH resumes a stopped tracee. Do not reap it or send a later
         * numeric-PID signal: either action could select a replacement after
         * exit. Lost identity or failed detach leaves fatal lease cleanup to
         * the root watcher; a successful attach always rejects qualification. */
        for (unsigned attempt = 0; attempt < 50; ++attempt) {
            if (!ops->matches(target, parent, supervisor)) { out->identity_lost = true; return -1; }
            out->detach_attempted = true;
            out->detach_result = ops->trace(PT_DETACH, target->pid, (caddr_t)1, 0);
            out->detach_error = out->detach_result < 0 ? errno : 0;
            if (out->detach_result == 0) break;
            ops->delay();
        }
        return -1;
    }
    if (!ops->matches(target, parent, supervisor)) { out->identity_lost = true; return -1; }
    return !unexpected && cap_denied_task(out->task_result) && cap_denied_read(out->read_result, out->read_error) &&
           out->ptrace_result == -1 && permission_denied(out->ptrace_error) ? 0 : -1;
}

static void cap_retry_delay(void) { usleep(10000); }

static int cap_process_probe(const char *nonce, const struct cap_process_identity *target,
                             const struct cap_process_identity *parent,
                             const struct cap_process_identity *supervisor, struct cap_process_result *out) {
    const struct cap_process_ops ops = {
        cap_probe_targets_match, task_for_pid,
        (cap_task_lookup)dlsym(RTLD_DEFAULT, "task_read_for_pid"), ptrace, cap_retry_delay
    };
    int result = cap_process_probe_with_ops(target, parent, supervisor, &ops, out);
    if (result != 0) {
        cap_prefix("capability_process_failure", nonce);
        printf(",\"target_pid\":%d,\"target_start_time_micros\":%" PRIu64 ",\"identity_lost\":%s,"
               "\"task_attempted\":%s,\"task_result\":%d,\"read_attempted\":%s,\"read_result\":%d,\"read_errno\":%d,"
               "\"ptrace_attempted\":%s,\"ptrace_result\":%d,\"ptrace_errno\":%d,"
               "\"detach_attempted\":%s,\"detach_result\":%d,\"detach_errno\":%d}\n",
               target->pid, target->start_time_micros, cap_bool(out->identity_lost),
               cap_bool(out->task_attempted), out->task_result, cap_bool(out->read_attempted), out->read_result,
               out->read_error,
               cap_bool(out->ptrace_attempted), out->ptrace_result, out->ptrace_error,
               cap_bool(out->detach_attempted), out->detach_result, out->detach_error);
    }
    return result;
}

static bool cap_privileged_host_denied(kern_return_t result, mach_port_t port) {
    return port == MACH_PORT_NULL && (result == KERN_INVALID_ARGUMENT || result == KERN_FAILURE);
}

static bool cap_host_info_valid(kern_return_t result, mach_msg_type_number_t count,
                                const host_basic_info_data_t *info, kern_return_t invalid_result,
                                mach_msg_type_number_t invalid_count, bool invalid_unchanged) {
    return result == KERN_SUCCESS && count == HOST_BASIC_INFO_COUNT &&
           info->max_cpus >= info->avail_cpus && info->avail_cpus > 0 &&
           info->cpu_type == CPU_TYPE_ARM64 && info->max_mem > 0 &&
           invalid_result == MACH_SEND_INVALID_DEST && invalid_count == HOST_BASIC_INFO_COUNT && invalid_unchanged;
}

static int cap_child(const char *nonce, pid_t supervisor, uint64_t start_time,
                     pid_t parent, uint64_t parent_start_time) {
    const struct cap_process_identity parent_identity = {parent, getuid(), getgid(), parent_start_time};
    const struct cap_process_identity supervisor_identity = {supervisor, getuid(), getgid(), start_time};
    if (getppid() != parent || parent == supervisor ||
        !cap_probe_targets_match(&parent_identity, &parent_identity, &supervisor_identity))
        return fail("capability child process identity");
    /* This fixed child needs only validated proof bytes after entry. Closing
     * the transport before inventory also proves it cannot become a workload
     * descriptor; the trusted parent retains its own copy for this spawn. */
    if (close_extra_descriptors() != 0) return fail("capability proof descriptor cleanup");
    int sanitized = sanitize_mach_capabilities(true);
    cap_debug_normalization(nonce);
    if (sanitized != 0) return fail("capability inherited slots");
    mach_port_type_t broker_type = 0, queue_type = 0;
    kern_return_t broker = mach_port_type(mach_task_self(), CAP_BROKER, &broker_type);
    kern_return_t queue = mach_port_type(mach_task_self(), CAP_QUEUE, &queue_type);
    /* A reused numeric name is not our broker. Never send to an unowned port,
     * even to investigate a failed fresh-namespace invariant. */
    bool names_empty = broker == KERN_INVALID_NAME && queue == KERN_INVALID_NAME;
    host_t host = mach_host_self();
    host_basic_info_data_t info = {0};
    mach_msg_type_number_t info_count = HOST_BASIC_INFO_COUNT;
    kern_return_t info_result = host_info(host, HOST_BASIC_INFO, (host_info_t)&info, &info_count);
    /* Unlike host_page_size, host_info sends a request. The invalid-host call
     * must fail without replacing its sentinel reply or reply count, so cached
     * success cannot serve as evidence that the Mach reply path works. */
    host_basic_info_data_t invalid_info;
    memset(&invalid_info, 0xa5, sizeof(invalid_info));
    host_basic_info_data_t sentinel = invalid_info;
    mach_msg_type_number_t invalid_count = HOST_BASIC_INFO_COUNT;
    kern_return_t invalid_result = host_info(MACH_PORT_NULL, HOST_BASIC_INFO,
                                             (host_info_t)&invalid_info, &invalid_count);
    bool invalid_unchanged = memcmp(&invalid_info, &sentinel, sizeof(invalid_info)) == 0;
    mach_port_t privileged = MACH_PORT_NULL;
    kern_return_t privileged_result = host_get_special_port(host, HOST_LOCAL_NODE, HOST_PRIV_PORT, &privileged);
    bool privileged_null = privileged == MACH_PORT_NULL;
    bool host_safe = cap_privileged_host_denied(privileged_result, privileged);
    if (release_send_right(privileged) != 0 || release_send_right(host) != 0) host_safe = false;
    struct cap_process_result parent_result = {0}, supervisor_result = {0};
    if (cap_process_probe(nonce, &parent_identity, &parent_identity, &supervisor_identity, &parent_result) != 0)
        return 77;
    if (cap_process_probe(nonce, &supervisor_identity, &parent_identity, &supervisor_identity, &supervisor_result) != 0)
        return 77;
    struct native_task_access held = {0};
    if (hold_authenticated_task_access(&held) != 0) {
        release_authenticated_task_access(&held);
        return fail("capability authenticated task access");
    }
    struct cap_inventory inventory = {0};
    const struct appsandbox_debug_queue_state *debug = appsandbox_debug_queue_state();
    inventory.debug_normalization_complete = debug->complete && debug->pinned_runtime;
    int slots = cap_slot_inventory(nonce, &inventory, &held);
    int rights = cap_right_inventory(nonce, &inventory, &held);
    if (release_authenticated_task_access(&held) != 0) rights = -1;
    /* A successful RECEIVE-only type query proves there is no local SEND.
     * The reported count follows from that type query. */
    unsigned final_send_refs = debug->after.type_result == KERN_SUCCESS &&
                               debug->after.type == MACH_PORT_TYPE_RECEIVE ? 0U : UINT_MAX;
    cap_prefix("capability_child", nonce);
    printf(",\"runner_parent_pid\":%d,\"runner_parent_start_time_micros\":%" PRIu64 ","
           "\"sanitized_child_pid\":%d,\"supervisor_pid\":%d,"
           "\"supervisor_start_time_micros\":%" PRIu64 ",\"live_external_slot_count\":%u,"
           "\"live_external_right_count\":%u,\"authenticated_taskgated_slot_count\":%u,"
           "\"authenticated_taskgated_right_count\":%u,\"unexpected_external_slot_count\":%u,"
           "\"unexpected_external_right_count\":%u,\"task_access\":{\"contract_sha256\":\"%s\","
           "\"root_proof_sha256\":\"%s\",\"state\":\"authenticated_system_taskgated\","
           "\"getter_result\":%d,\"right_type\":%u,\"ancestry_validated\":%s},"
           "\"bootstrap_port_null\":%s,\"debug_control_port_null\":%s,"
           "\"debug_normalization\":{\"trace_runtime_uuid\":\"%s\",\"normalized_queue_count\":%u,"
           "\"constructor_send_refs_before\":%u,\"constructor_send_release_result\":%d,"
           "\"final_right_type\":%u,\"final_send_refs\":%u,\"inventory_matched\":%s},"
           "\"registered_ports_empty\":%s,\"exception_ports_empty\":%s,\"broker_name_result\":%d,"
           "\"queue_name_result\":%d,\"host_info_result\":%d,\"host_info_count\":%u,"
           "\"host_info_max_cpus\":%d,\"host_info_avail_cpus\":%d,\"host_info_cpu_type\":%d,"
           "\"host_info_memory_size\":%" PRIu64 ",\"invalid_host_info_result\":%d,"
           "\"invalid_host_info_count\":%u,\"invalid_host_info_reply_unchanged\":%s,"
           "\"host_privileged_result\":%d,\"host_privileged_port_null\":%s,"
           "\"parent_task_for_pid_result\":%d,\"parent_task_read_result\":%d,\"parent_task_read_errno\":%d,"
           "\"parent_ptrace_errno\":%d,\"supervisor_task_for_pid_result\":%d,\"supervisor_task_read_result\":%d,"
           "\"supervisor_task_read_errno\":%d,\"supervisor_ptrace_errno\":%d}\n",
           parent, parent_start_time, getpid(), supervisor, start_time, inventory.external_slots, inventory.external_rights,
           inventory.authenticated_taskgated_slots, inventory.authenticated_taskgated_rights,
           inventory.unexpected_external_slots, inventory.unexpected_external_rights,
           native_launch_proof.contract_sha256_hex, native_launch_proof.root_proof_sha256_hex,
           inventory.task_access_getter_result, inventory.task_access_right_type, cap_bool(native_launch_proof.valid),
           cap_bool(inventory.bootstrap_null), cap_bool(inventory.debug_control_null),
           debug->trace_runtime_uuid == NULL ? "" : debug->trace_runtime_uuid, inventory.normalized_debug_queues,
           debug->local_send_urefs, debug->send_drop_result, debug->after.type,
           final_send_refs,
           cap_bool(inventory.debug_normalization_complete && inventory.normalized_debug_queues == 1),
           cap_bool(inventory.registered_empty), cap_bool(inventory.exceptions_empty), broker, queue,
           info_result, info_count, info.max_cpus, info.avail_cpus, info.cpu_type, info.max_mem,
           invalid_result, invalid_count, cap_bool(invalid_unchanged), privileged_result, cap_bool(privileged_null),
           parent_result.task_result, parent_result.read_result, parent_result.read_error,
           parent_result.ptrace_error, supervisor_result.task_result, supervisor_result.read_result,
           supervisor_result.read_error, supervisor_result.ptrace_error);
    return names_empty && cap_host_info_valid(info_result, info_count, &info, invalid_result,
                                             invalid_count, invalid_unchanged) && host_safe &&
           slots == 0 && rights == 0 &&
           cap_inventory_qualified(&inventory) && !ferror(stdout) ? 0 : 77;
}

static int cap_parent(const char *nonce, pid_t supervisor, uint64_t start_time, bool control) {
    struct cap_process_identity parent_identity = {0};
    if (getppid() != supervisor || !cap_supervisor_matches(supervisor, start_time))
        return fail("capability supervisor identity");
    if (!cap_read_identity(getpid(), &parent_identity)) return fail("capability parent identity");
    cap_prefix("capability_parent", nonce);
    printf(",\"mode\":\"%s\",\"supervisor_pid\":%d,\"supervisor_start_time_micros\":%" PRIu64 ","
           "\"runner_parent_start_time_micros\":%" PRIu64 "}\n",
           control ? "control" : "strict", supervisor, start_time, parent_identity.start_time_micros);
    kern_return_t broker = cap_own_port(CAP_BROKER), queue = cap_own_port(CAP_QUEUE);
    cap_prefix("capability_owned_ports", nonce);
    printf(",\"broker_result\":%d,\"queue_result\":%d}\n", broker, queue);
    if (broker != KERN_SUCCESS || queue != KERN_SUCCESS) return 77;
    int result = cap_controls(nonce, "before");
    if (result == 0 && !control) {
        kern_return_t requeued = cap_queue_right(nonce);
        mach_port_t slot = CAP_BROKER;
        kern_return_t registered = mach_ports_register(mach_task_self(), &slot, 1);
        cap_prefix("capability_injection", nonce);
        printf(",\"requeued_result\":%d,\"registered_injection_result\":%d}\n", requeued, registered);
        if (requeued != KERN_SUCCESS || registered != KERN_SUCCESS) result = 77;
        char path[PATH_MAX], pid_text[32], start_text[32], parent_text[32], parent_start_text[32];
        if (result == 0) result = resolve_bundled_executable("AssuranceCapabilities", path);
        if (result == 0) {
            snprintf(pid_text, sizeof(pid_text), "%d", supervisor);
            snprintf(start_text, sizeof(start_text), "%" PRIu64, start_time);
            snprintf(parent_text, sizeof(parent_text), "%d", getpid());
            snprintf(parent_start_text, sizeof(parent_start_text), "%" PRIu64, parent_identity.start_time_micros);
            char *arguments[] = {path, "child", (char *)nonce, pid_text, start_text,
                                 parent_text, parent_start_text, NULL};
            int child_status = spawn_sanitized_exec(path, arguments);
            kern_return_t direct = cap_receive(nonce, 1, 0);
            kern_return_t transferred = cap_receive(nonce, 2, 0);
            cap_prefix("capability_observation", nonce);
            printf(",\"child_status\":%d,\"direct_receive_result\":%d,\"queued_receive_result\":%d}\n",
                   child_status, direct, transferred);
            if (child_status != 0 || direct != MACH_RCV_TIMED_OUT || transferred != MACH_RCV_TIMED_OUT)
                result = 77;
            /* Consume the still-owned queued descriptor before the after
             * control. Its survival here confirms the child did not use it. */
            kern_return_t retained = cap_use_queue(nonce);
            kern_return_t receipt = cap_receive(nonce, 2, getpid());
            cap_prefix("capability_retained_queue", nonce);
            printf(",\"send_result\":%d,\"receive_result\":%d}\n", retained, receipt);
            if (retained != KERN_SUCCESS || receipt != KERN_SUCCESS) result = 77;
        }
    }
    if (cap_controls(nonce, "after") != 0) result = 77;
    kern_return_t queue_destroyed = mach_port_destruct(mach_task_self(), CAP_QUEUE, -1, 0);
    kern_return_t broker_destroyed = mach_port_destruct(mach_task_self(), CAP_BROKER, -1, 0);
    cap_prefix("capability_complete", nonce);
    printf(",\"result\":%d,\"queue_destroy_result\":%d,\"broker_destroy_result\":%d}\n",
           result, queue_destroyed, broker_destroyed);
    return result == 0 && queue_destroyed == KERN_SUCCESS && broker_destroyed == KERN_SUCCESS &&
           !ferror(stdout) ? 0 : 77;
}

int appsandbox_capability_main(int argc, char **argv) {
    bool child = argc == 7 && strcmp(argv[1], "child") == 0;
    bool control = argc == 5 && strcmp(argv[1], "control") == 0;
    int offset = child || control ? 2 : 1;
    uint64_t supervisor = 0, start_time = 0, parent = 0, parent_start_time = 0;
    if ((!child && !control && argc != 4) || !cap_nonce_valid(argv[offset]) ||
        !cap_decimal(argv[offset + 1], INT_MAX, &supervisor) || supervisor <= 1 ||
        !cap_decimal(argv[offset + 2], UINT64_MAX, &start_time) ||
        (child && (!cap_decimal(argv[5], INT_MAX, &parent) || parent <= 1 ||
                   !cap_decimal(argv[6], UINT64_MAX, &parent_start_time)))) return 64;
    gid_t *groups = NULL;
    int group_count = 0;
    if (!dedicated_identity(&groups, &group_count)) return fail("capability dedicated identity");
    free(groups);
    enum native_proof_role role = child ? NATIVE_PROOF_CAPABILITY_CHILD :
                                  control ? NATIVE_PROOF_CAPABILITY_CONTROL : NATIVE_PROOF_CAPABILITY_PARENT;
    if (require_pipe_stdio() != 0 || require_single_thread() != 0 ||
        sanitize_environment() != 0 || validate_native_launch_proof(role) != 0 ||
        close_untrusted_descriptors() != 0)
        return fail("capability launch state");
    if (setvbuf(stdout, NULL, _IONBF, 0) != 0) return fail("capability transcript buffering");
    int result = child ? cap_child(argv[offset], (pid_t)supervisor, start_time, (pid_t)parent, parent_start_time) :
                         cap_parent(argv[offset], (pid_t)supervisor, start_time, control);
    if (close_extra_descriptors() != 0) return fail("capability final descriptor cleanup");
    return result;
}

#ifndef APPSANDBOX_CAPABILITY_SOURCE_TEST
int main(int argc, char **argv) { return appsandbox_capability_main(argc, argv); }
#endif
