// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

#ifndef OPENSHELL_NATIVE_DEBUG_QUEUE_H
#define OPENSHELL_NATIVE_DEBUG_QUEUE_H

#include <libproc.h>
#include <mach/mach.h>
#include <mach/task_special_ports.h>
#include <mach-o/dyld.h>
#include <mach-o/loader.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/proc_info.h>
#include <sys/sysctl.h>
#include <unistd.h>

#define APPSANDBOX_TRACE_RUNTIME_UUID "314A8A89-4715-32B9-ABC2-B3087149C8B7"
#define APPSANDBOX_TRACE_PRODUCT_VERSION "26.7.1"
#define APPSANDBOX_TRACE_OS_BUILD "25G241"

struct appsandbox_debug_queue_snapshot {
    kern_return_t type_result;
    mach_port_type_t type;
    bool attributes_queried;
    kern_return_t attributes_result;
    mach_msg_type_number_t attributes_count;
    mach_port_status_t status;
};

struct appsandbox_debug_queue_identity {
    pid_t pid;
    uid_t uid;
    gid_t gid;
    uint64_t start_time_micros;
};

/* This record belongs to one process and one retained receive right. A failed
 * first attempt is terminal; null slot10 alone never establishes normalization.
 * The receive right is never destroyed or transferred by this helper. */
struct appsandbox_debug_queue_state {
    bool attempted;
    bool complete;
    bool pinned_runtime;
    const char *trace_runtime_uuid;
    pid_t owner_pid;
    uid_t owner_uid;
    gid_t owner_gid;
    uint64_t owner_start_time_micros;
    mach_port_t original_slot_port;
    mach_port_t retained_port;
    kern_return_t getter_result;
    kern_return_t clear_result;
    kern_return_t getter_after_clear_result;
    bool getter_after_clear_null;
    kern_return_t getter_after_clear_release_result;
    kern_return_t getter_release_result;
    kern_return_t refs_result;
    mach_port_urefs_t local_send_urefs;
    kern_return_t send_drop_result;
    struct appsandbox_debug_queue_snapshot before;
    struct appsandbox_debug_queue_snapshot after;
};

/* Tests substitute inert operations in normalize_with_ops. The public
 * normalizer always uses the fixed native operations below; launch inputs
 * cannot select operations or a caller-provided port name. */
struct appsandbox_debug_queue_ops {
    bool (*identity)(struct appsandbox_debug_queue_identity *);
    bool (*runtime_pinned)(void);
    kern_return_t (*get_special)(mach_port_t *);
    kern_return_t (*clear_special)(void);
    kern_return_t (*type)(mach_port_t, mach_port_type_t *);
    kern_return_t (*attributes)(mach_port_t, mach_port_status_t *, mach_msg_type_number_t *);
    kern_return_t (*release_send)(mach_port_t);
    kern_return_t (*refs)(mach_port_t, mach_port_urefs_t *);
    kern_return_t (*drop_send)(mach_port_t);
};

static inline bool appsandbox_debug_queue_identity_native(struct appsandbox_debug_queue_identity *out) {
    struct proc_bsdinfo process = {0};
    struct proc_taskinfo task = {0};
    pid_t pid = getpid();
    uid_t uid = getuid();
    gid_t gid = getgid();
    if (pid <= 1 || uid == 0 || uid != geteuid() || gid != getegid() ||
        proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &process, sizeof(process)) != sizeof(process) ||
        proc_pidinfo(pid, PROC_PIDTASKINFO, 0, &task, sizeof(task)) != sizeof(task) ||
        process.pbi_pid != (uint32_t)pid || process.pbi_uid != uid || process.pbi_ruid != uid ||
        process.pbi_svuid != uid || process.pbi_gid != gid || process.pbi_rgid != gid ||
        process.pbi_svgid != gid || task.pti_threadnum != 1 || process.pbi_start_tvusec >= 1000000 ||
        process.pbi_start_tvsec > (UINT64_MAX - process.pbi_start_tvusec) / 1000000) return false;
    *out = (struct appsandbox_debug_queue_identity){pid, uid, gid,
        process.pbi_start_tvsec * 1000000 + process.pbi_start_tvusec};
    return out->start_time_micros != 0;
}

/* Only the inspected ARM64e image and OS build have a verified constructor and
 * receive-only cached-name consumers. Do not infer compatibility from the
 * library path, another architecture, or a future build with similar flags. */
static inline bool appsandbox_debug_queue_runtime_native(void) {
    static const unsigned char expected_uuid[16] = {
        0x31, 0x4a, 0x8a, 0x89, 0x47, 0x15, 0x32, 0xb9,
        0xab, 0xc2, 0xb3, 0x08, 0x71, 0x49, 0xc8, 0xb7,
    };
    char product[32] = {0}, build[32] = {0};
    size_t product_size = sizeof(product), build_size = sizeof(build);
    if (sysctlbyname("kern.osproductversion", product, &product_size, NULL, 0) != 0 ||
        sysctlbyname("kern.osversion", build, &build_size, NULL, 0) != 0) return false;
    if (product_size != sizeof(APPSANDBOX_TRACE_PRODUCT_VERSION) ||
        memcmp(product, APPSANDBOX_TRACE_PRODUCT_VERSION, sizeof(APPSANDBOX_TRACE_PRODUCT_VERSION)) != 0 ||
        build_size != sizeof(APPSANDBOX_TRACE_OS_BUILD) ||
        memcmp(build, APPSANDBOX_TRACE_OS_BUILD, sizeof(APPSANDBOX_TRACE_OS_BUILD)) != 0) {
        fprintf(stderr, "appsandbox runner: debug queue runtime is on macOS %.31s (%.31s), expected "
                APPSANDBOX_TRACE_PRODUCT_VERSION " (" APPSANDBOX_TRACE_OS_BUILD
                "); requalify for this macOS build\n", product, build);
        return false;
    }
    uint32_t count = _dyld_image_count();
    if (count == 0 || count > 8192) return false;
    unsigned matches = 0;
    for (uint32_t index = 0; index < count; ++index) {
        const char *name = _dyld_get_image_name(index);
        if (name == NULL || strcmp(name, "/usr/lib/system/libsystem_trace.dylib") != 0) continue;
        const struct mach_header_64 *header = (const struct mach_header_64 *)_dyld_get_image_header(index);
        if (header == NULL || header->magic != MH_MAGIC_64 || header->cputype != CPU_TYPE_ARM64 ||
            (header->cpusubtype & ~CPU_SUBTYPE_MASK) != CPU_SUBTYPE_ARM64E ||
            header->sizeofcmds > 16U * 1024U * 1024U || header->ncmds > 4096) return false;
        const unsigned char *cursor = (const unsigned char *)(header + 1);
        size_t remaining = header->sizeofcmds;
        unsigned uuid_commands = 0;
        for (uint32_t command_index = 0; command_index < header->ncmds; ++command_index) {
            if (remaining < sizeof(struct load_command)) return false;
            const struct load_command *command = (const struct load_command *)cursor;
            if (command->cmdsize < sizeof(*command) || command->cmdsize > remaining ||
                command->cmdsize % 8 != 0) return false;
            if (command->cmd == LC_UUID) {
                if (command->cmdsize != sizeof(struct uuid_command) || ++uuid_commands != 1) return false;
                const uint8_t *uuid = ((const struct uuid_command *)command)->uuid;
                if (memcmp(uuid, expected_uuid, 16) != 0) {
                    fprintf(stderr, "appsandbox runner: libsystem_trace UUID is "
                            "%02X%02X%02X%02X-%02X%02X-%02X%02X-%02X%02X-%02X%02X%02X%02X%02X%02X, expected "
                            APPSANDBOX_TRACE_RUNTIME_UUID "; requalify for this macOS build\n",
                            uuid[0], uuid[1], uuid[2], uuid[3], uuid[4], uuid[5], uuid[6], uuid[7],
                            uuid[8], uuid[9], uuid[10], uuid[11], uuid[12], uuid[13], uuid[14], uuid[15]);
                    return false;
                }
            }
            cursor += command->cmdsize;
            remaining -= command->cmdsize;
        }
        if (remaining != 0 || uuid_commands != 1 || ++matches != 1) return false;
    }
    return matches == 1 && count == _dyld_image_count();
}

static inline bool appsandbox_debug_queue_expected(const struct appsandbox_debug_queue_snapshot *snapshot,
                                                   bool has_send) {
    const mach_port_status_t *status = &snapshot->status;
    return snapshot->type_result == KERN_SUCCESS && snapshot->attributes_queried &&
        snapshot->attributes_result == KERN_SUCCESS &&
        snapshot->attributes_count == MACH_PORT_RECEIVE_STATUS_COUNT &&
        snapshot->type == (MACH_PORT_TYPE_RECEIVE | (has_send ? MACH_PORT_TYPE_SEND : 0)) &&
        status->mps_msgcount == 0 && status->mps_srights == (has_send ? 1 : 0) &&
        status->mps_sorights == 0 && status->mps_mscount == 1 && status->mps_pset == 0 &&
        status->mps_nsrequest == 0 && status->mps_pdrequest == 0 && status->mps_seqno == 0 &&
        status->mps_qlimit == 5 &&
        status->mps_flags == (MACH_PORT_STATUS_FLAG_GUARDED | MACH_PORT_STATUS_FLAG_STRICT_GUARD);
}

static inline void appsandbox_debug_queue_observe(const struct appsandbox_debug_queue_ops *ops,
                                                 mach_port_t name,
                                                 struct appsandbox_debug_queue_snapshot *snapshot) {
    *snapshot = (struct appsandbox_debug_queue_snapshot){.type_result = KERN_FAILURE,
        .attributes_result = KERN_FAILURE, .attributes_count = MACH_PORT_RECEIVE_STATUS_COUNT};
    snapshot->type_result = ops->type(name, &snapshot->type);
    if (snapshot->type_result != KERN_SUCCESS || !(snapshot->type & MACH_PORT_TYPE_RECEIVE)) return;
    snapshot->attributes_queried = true;
    snapshot->attributes_result = ops->attributes(name, &snapshot->status, &snapshot->attributes_count);
}

static inline bool appsandbox_debug_queue_same_owner(const struct appsandbox_debug_queue_state *state,
                                                    const struct appsandbox_debug_queue_identity *identity) {
    return identity->pid == state->owner_pid && identity->uid == state->owner_uid &&
        identity->gid == state->owner_gid && identity->start_time_micros == state->owner_start_time_micros;
}

static inline int appsandbox_debug_queue_normalize_with_ops(struct appsandbox_debug_queue_state *state,
                                                           const struct appsandbox_debug_queue_ops *ops) {
    struct appsandbox_debug_queue_identity identity = {0};
    if (state->attempted) {
        if (!state->complete || !ops->identity(&identity) || !appsandbox_debug_queue_same_owner(state, &identity) ||
            !ops->runtime_pinned()) { state->complete = false; return -1; }
        mach_port_t slot = MACH_PORT_NULL;
        kern_return_t result = ops->get_special(&slot);
        if (result != KERN_SUCCESS || slot != MACH_PORT_NULL) {
            if (result == KERN_SUCCESS && MACH_PORT_VALID(slot)) (void)ops->release_send(slot);
            state->complete = false;
            return -1;
        }
        appsandbox_debug_queue_observe(ops, state->retained_port, &state->after);
        state->complete = appsandbox_debug_queue_expected(&state->after, false);
        return state->complete ? 0 : -1;
    }
    *state = (struct appsandbox_debug_queue_state){.attempted = true,
        .trace_runtime_uuid = APPSANDBOX_TRACE_RUNTIME_UUID, .getter_result = KERN_FAILURE,
        .clear_result = KERN_FAILURE, .getter_after_clear_result = KERN_FAILURE,
        .getter_after_clear_release_result = KERN_FAILURE, .getter_release_result = KERN_FAILURE,
        .refs_result = KERN_FAILURE, .send_drop_result = KERN_FAILURE};
    if (!ops->identity(&identity)) return -1;
    state->owner_pid = identity.pid;
    state->owner_uid = identity.uid;
    state->owner_gid = identity.gid;
    state->owner_start_time_micros = identity.start_time_micros;
    state->pinned_runtime = ops->runtime_pinned();
    if (!state->pinned_runtime) return -1;
    state->getter_result = ops->get_special(&state->original_slot_port);
    if (state->getter_result != KERN_SUCCESS || !MACH_PORT_VALID(state->original_slot_port)) return -1;
    mach_port_t name = state->original_slot_port;
    appsandbox_debug_queue_observe(ops, name, &state->before);
    if (!appsandbox_debug_queue_expected(&state->before, true)) {
        state->getter_release_result = ops->release_send(name);
        return -1;
    }
    /* Receive ownership keeps this name live after every SEND release. Before
     * each mutation, require the pinned queue's empty/no-notification state.
     * An unknown queue is never unguarded, destroyed, drained, or granted. */
    state->retained_port = name;
    state->clear_result = ops->clear_special();
    mach_port_t slot = MACH_PORT_NULL;
    state->getter_after_clear_result = ops->get_special(&slot);
    state->getter_after_clear_null = state->getter_after_clear_result == KERN_SUCCESS && slot == MACH_PORT_NULL;
    state->getter_after_clear_release_result = KERN_SUCCESS;
    if (state->getter_after_clear_result == KERN_SUCCESS && MACH_PORT_VALID(slot))
        state->getter_after_clear_release_result = ops->release_send(slot);
    state->getter_release_result = ops->release_send(name);
    if (state->clear_result != KERN_SUCCESS || !state->getter_after_clear_null ||
        state->getter_after_clear_release_result != KERN_SUCCESS || state->getter_release_result != KERN_SUCCESS) return -1;
    struct appsandbox_debug_queue_snapshot before_drop;
    appsandbox_debug_queue_observe(ops, name, &before_drop);
    if (!appsandbox_debug_queue_expected(&before_drop, true) || !ops->identity(&identity) ||
        !appsandbox_debug_queue_same_owner(state, &identity)) return -1;
    state->refs_result = ops->refs(name, &state->local_send_urefs);
    if (state->refs_result != KERN_SUCCESS || state->local_send_urefs != 1) return -1;
    /* The constructor inserted one local SEND. Its last explicit SEND decrement
     * preserves the guarded receive right and historical make-send count1. */
    state->send_drop_result = ops->drop_send(name);
    appsandbox_debug_queue_observe(ops, name, &state->after);
    state->complete = state->send_drop_result == KERN_SUCCESS &&
        appsandbox_debug_queue_expected(&state->after, false) && ops->identity(&identity) &&
        appsandbox_debug_queue_same_owner(state, &identity);
    return state->complete ? 0 : -1;
}

/* The caller supplies a fresh successful RECEIVE_STATUS observation. Historical
 * make-send count1 is accepted only for this recorded queue in this process;
 * identical attributes on any other name remain unclassified. */
static inline bool appsandbox_debug_queue_matches_state(const struct appsandbox_debug_queue_state *state,
                                                        const struct appsandbox_debug_queue_identity *identity,
                                                        mach_port_t name, const mach_port_status_t *status,
                                                        mach_port_type_t type) {
    if (!state->attempted || !state->complete || !state->pinned_runtime ||
        state->trace_runtime_uuid == NULL || strcmp(state->trace_runtime_uuid, APPSANDBOX_TRACE_RUNTIME_UUID) != 0 ||
        !MACH_PORT_VALID(name) || name != state->retained_port || name != state->original_slot_port ||
        !appsandbox_debug_queue_same_owner(state, identity)) return false;
    struct appsandbox_debug_queue_snapshot fresh = {.type_result = KERN_SUCCESS, .type = type,
        .attributes_queried = true, .attributes_result = KERN_SUCCESS,
        .attributes_count = MACH_PORT_RECEIVE_STATUS_COUNT, .status = *status};
    return appsandbox_debug_queue_expected(&fresh, false);
}

static inline kern_return_t appsandbox_debug_queue_get_native(mach_port_t *name) {
    return task_get_special_port(mach_task_self(), TASK_DEBUG_CONTROL_PORT, name);
}
static inline kern_return_t appsandbox_debug_queue_clear_native(void) {
    return task_set_special_port(mach_task_self(), TASK_DEBUG_CONTROL_PORT, MACH_PORT_NULL);
}
static inline kern_return_t appsandbox_debug_queue_type_native(mach_port_t name, mach_port_type_t *type) {
    return mach_port_type(mach_task_self(), name, type);
}
static inline kern_return_t appsandbox_debug_queue_attributes_native(mach_port_t name, mach_port_status_t *status,
                                                                    mach_msg_type_number_t *count) {
    return mach_port_get_attributes(mach_task_self(), name, MACH_PORT_RECEIVE_STATUS, (mach_port_info_t)status, count);
}
static inline kern_return_t appsandbox_debug_queue_release_native(mach_port_t name) {
    return mach_port_deallocate(mach_task_self(), name);
}
static inline kern_return_t appsandbox_debug_queue_refs_native(mach_port_t name, mach_port_urefs_t *refs) {
    return mach_port_get_refs(mach_task_self(), name, MACH_PORT_RIGHT_SEND, refs);
}
static inline kern_return_t appsandbox_debug_queue_drop_native(mach_port_t name) {
    return mach_port_mod_refs(mach_task_self(), name, MACH_PORT_RIGHT_SEND, -1);
}

static struct appsandbox_debug_queue_state appsandbox_debug_queue_record;

static inline const struct appsandbox_debug_queue_state *appsandbox_debug_queue_state(void) {
    return &appsandbox_debug_queue_record;
}

/* This state is not inherited as authority across fork, and a fresh exec
 * recreates libtrace's intrinsic queue. The check covers the current native
 * process before handoff; it does not promise slot10 stays null after exec. */
static inline int appsandbox_debug_queue_normalize(void) {
    static const struct appsandbox_debug_queue_ops ops = {
        appsandbox_debug_queue_identity_native, appsandbox_debug_queue_runtime_native,
        appsandbox_debug_queue_get_native, appsandbox_debug_queue_clear_native,
        appsandbox_debug_queue_type_native, appsandbox_debug_queue_attributes_native,
        appsandbox_debug_queue_release_native, appsandbox_debug_queue_refs_native,
        appsandbox_debug_queue_drop_native,
    };
    return appsandbox_debug_queue_normalize_with_ops(&appsandbox_debug_queue_record, &ops);
}

static inline bool appsandbox_debug_queue_matches(mach_port_t name, const mach_port_status_t *status,
                                                 mach_port_type_t type) {
    struct appsandbox_debug_queue_identity identity;
    return appsandbox_debug_queue_identity_native(&identity) &&
        appsandbox_debug_queue_matches_state(&appsandbox_debug_queue_record, &identity, name, status, type);
}

#endif
