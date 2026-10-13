// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

/* These source tests exercise the installed parser and receive-right guard
 * with simulated attribute replies. The coordinator separately runs the
 * signed dedicated-UID probe to obtain OS assurance receipts. */
#define APPSANDBOX_CAPABILITY_SOURCE_TEST 1
#define mach_port_get_attributes capability_test_get_attributes
#include "../src/assurance_capabilities.c"
#undef mach_port_get_attributes

static mach_port_status_t attribute_status;
static kern_return_t attribute_result;
static mach_msg_type_number_t attribute_count = MACH_PORT_RECEIVE_STATUS_COUNT;
static unsigned attribute_calls;

kern_return_t capability_test_get_attributes(ipc_space_read_t task, mach_port_name_t name,
                                             mach_port_flavor_t flavor, mach_port_info_t info,
                                             mach_msg_type_number_t *count) {
    (void)task;
    (void)name;
    ++attribute_calls;
    if (flavor != MACH_PORT_RECEIVE_STATUS || *count < MACH_PORT_RECEIVE_STATUS_COUNT)
        return KERN_INVALID_ARGUMENT;
    memcpy(info, &attribute_status, sizeof(attribute_status));
    *count = attribute_count;
    return attribute_result;
}

static int require(bool condition, const char *name) {
    if (condition) return 0;
    fprintf(stderr, "capability source test failed: %s\n", name);
    return 1;
}

static int nonce_and_integer_tests(void) {
    int failed = 0;
    uint64_t number = 0;
    failed += require(cap_nonce_valid("0123456789abcdef0123456789abcdef"), "valid nonce");
    failed += require(!cap_nonce_valid("0123456789abcdef0123456789abcdeF"), "uppercase nonce");
    failed += require(!cap_nonce_valid("0123456789abcdef0123456789abcdef0"), "long nonce");
    failed += require(!cap_nonce_valid("0123456789abcdef0123456789abcde\n"), "newline nonce");
    failed += require(!cap_nonce_valid(""), "empty nonce");
    failed += require(cap_decimal("18446744073709551615", UINT64_MAX, &number) && number == UINT64_MAX,
                      "maximum timestamp");
    failed += require(!cap_decimal("18446744073709551616", UINT64_MAX, &number), "overflow timestamp");
    failed += require(!cap_decimal("2147483648", INT_MAX, &number), "overflow PID");
    failed += require(!cap_decimal("-1", INT_MAX, &number), "negative PID");
    failed += require(!cap_decimal("+1", INT_MAX, &number), "signed PID");
    failed += require(!cap_decimal(" 1", INT_MAX, &number), "whitespace PID");
    failed += require(!cap_decimal("1\n", INT_MAX, &number), "newline PID");
    failed += require(!cap_decimal("0", UINT64_MAX, &number), "zero timestamp");
    failed += require(!cap_decimal("", UINT64_MAX, &number), "empty timestamp");
    return failed;
}

static int reply_right_tests(void) {
    int failed = 0;
    struct cap_receive_observation observed = {0};
    attribute_result = KERN_SUCCESS;
    attribute_status = (mach_port_status_t){0};
    failed += require(cap_local_receive(123, MACH_PORT_TYPE_RECEIVE, &observed), "empty local receive");
    failed += require(observed.queried && observed.complete && observed.result == KERN_SUCCESS &&
                      observed.count == MACH_PORT_RECEIVE_STATUS_COUNT, "complete receive observation");
    attribute_status.mps_msgcount = 1;
    failed += require(!cap_local_receive(123, MACH_PORT_TYPE_RECEIVE, &observed), "queued message");
    attribute_status = (mach_port_status_t){.mps_srights = 1};
    failed += require(!cap_local_receive(123, MACH_PORT_TYPE_RECEIVE, &observed), "live sender");
    attribute_status = (mach_port_status_t){.mps_sorights = 1};
    failed += require(!cap_local_receive(123, MACH_PORT_TYPE_RECEIVE, &observed), "send-once capability");
    attribute_status = (mach_port_status_t){.mps_mscount = 1};
    failed += require(!cap_local_receive(123, MACH_PORT_TYPE_RECEIVE, &observed), "exported receive right");
    attribute_status = (mach_port_status_t){.mps_pset = 1};
    failed += require(!cap_local_receive(123, MACH_PORT_TYPE_RECEIVE, &observed), "port-set membership");
    attribute_status = (mach_port_status_t){0};
    attribute_result = KERN_FAILURE;
    failed += require(!cap_local_receive(123, MACH_PORT_TYPE_RECEIVE, &observed), "attribute failure");
    failed += require(observed.queried && !observed.complete && observed.result == KERN_FAILURE,
                      "filled failed attributes cannot classify a normalized queue");
    attribute_result = KERN_SUCCESS;
    attribute_count = MACH_PORT_RECEIVE_STATUS_COUNT - 1;
    failed += require(!cap_local_receive(123, MACH_PORT_TYPE_RECEIVE, &observed), "short attributes");
    failed += require(observed.queried && !observed.complete && observed.count == MACH_PORT_RECEIVE_STATUS_COUNT - 1,
                      "truncated attributes cannot classify a normalized queue");
    attribute_count = MACH_PORT_RECEIVE_STATUS_COUNT;
    unsigned calls = attribute_calls;
    failed += require(!cap_local_receive(123, MACH_PORT_TYPE_SEND, &observed), "external send right");
    failed += require(!cap_local_receive(123, MACH_PORT_TYPE_SEND_RECEIVE, &observed), "unidentified send-receive right");
    failed += require(!cap_local_receive(123, MACH_PORT_TYPE_DEAD_NAME, &observed), "unexplained dead name");
    failed += require(attribute_calls == calls, "unknown rights never passed to receive getter");
    failed += require(!observed.queried && !observed.complete && observed.count == 0,
                      "unqueried rights retain no receive observation");
    return failed;
}

/* These simulated names belong to one process's IPC namespace.
 * Only the root-proof validator may set valid in production. The
 * fixture toggles that result to prove that a SEND type alone grants nothing. */
static int taskgated_classification_tests(void) {
    int failed = 0;
    bool prior_valid = native_launch_proof.valid;
    struct native_task_access held = {.port = 0x200003U, .getter_result = KERN_SUCCESS,
                                      .right_type = MACH_PORT_TYPE_SEND};
    native_launch_proof.valid = false;
    failed += require(!cap_authenticated_taskgated_right(&held, held.port, MACH_PORT_TYPE_SEND),
                      "taskgated SEND without validated root proof");
    native_launch_proof.valid = true;
    failed += require(cap_authenticated_taskgated_right(&held, held.port, MACH_PORT_TYPE_SEND),
                      "exact held taskgated SEND with validated proof");
    failed += require(!cap_authenticated_taskgated_right(&held, held.port + 0x100U, MACH_PORT_TYPE_SEND),
                      "unrelated SEND cannot inherit taskgated classification");
    const mach_port_type_t unexpected_types[] = {
        0, MACH_PORT_TYPE_RECEIVE, MACH_PORT_TYPE_SEND_RECEIVE, MACH_PORT_TYPE_SEND_ONCE,
        MACH_PORT_TYPE_PORT_SET, MACH_PORT_TYPE_DEAD_NAME, MACH_PORT_TYPE_SEND | MACH_PORT_TYPE_DNREQUEST
    };
    for (size_t index = 0; index < sizeof(unexpected_types) / sizeof(*unexpected_types); ++index)
        failed += require(!cap_authenticated_taskgated_right(&held, held.port, unexpected_types[index]),
                          "held name must retain exact SEND type, including debug-like SEND_RECEIVE rejection");
    held.getter_result = KERN_FAILURE;
    failed += require(!cap_authenticated_taskgated_right(&held, held.port, MACH_PORT_TYPE_SEND),
                      "failed task-access getter");
    held.getter_result = KERN_SUCCESS;
    held.right_type = MACH_PORT_TYPE_SEND_RECEIVE;
    failed += require(!cap_authenticated_taskgated_right(&held, held.port, MACH_PORT_TYPE_SEND),
                      "unvalidated held right type");
    held.right_type = MACH_PORT_TYPE_SEND;
    held.port = MACH_PORT_NULL;
    failed += require(!cap_authenticated_taskgated_right(&held, MACH_PORT_NULL, MACH_PORT_TYPE_SEND),
                      "null held task-access name");
    held.port = MACH_PORT_DEAD;
    failed += require(!cap_authenticated_taskgated_right(&held, MACH_PORT_DEAD, MACH_PORT_TYPE_SEND),
                      "dead held task-access name");
    failed += require(!cap_authenticated_taskgated_right(NULL, 0x200003U, MACH_PORT_TYPE_SEND),
                      "missing held task-access reference");
    native_launch_proof.valid = prior_valid;
    return failed;
}

static int taskgated_inventory_tests(void) {
    int failed = 0;
    bool prior_valid = native_launch_proof.valid;
    const struct cap_inventory qualified = {
        .external_slots = 1, .external_rights = 1,
        .authenticated_taskgated_slots = 1, .authenticated_taskgated_rights = 1,
        .normalized_debug_queues = 1, .debug_normalization_complete = true,
        .task_access_getter_result = KERN_SUCCESS, .task_access_right_type = MACH_PORT_TYPE_SEND,
        .task_access_authenticated = true, .bootstrap_null = true, .debug_control_null = true,
        .registered_empty = true, .exceptions_empty = true
    };
    native_launch_proof.valid = false;
    failed += require(!cap_inventory_qualified(&qualified), "inventory cannot create proof authority");
    native_launch_proof.valid = true;
    failed += require(cap_inventory_qualified(&qualified), "one held authenticated slot and right");
    struct cap_inventory changed = qualified;
    changed.external_slots = 0;
    failed += require(!cap_inventory_qualified(&changed), "missing live task-access slot");
    changed = qualified;
    changed.external_rights = 2;
    failed += require(!cap_inventory_qualified(&changed), "extra live right cannot be subtracted");
    changed = qualified;
    changed.authenticated_taskgated_slots = 0;
    failed += require(!cap_inventory_qualified(&changed), "unclassified task-access slot");
    changed = qualified;
    changed.authenticated_taskgated_rights = 2;
    failed += require(!cap_inventory_qualified(&changed), "duplicate authenticated right");
    changed = qualified;
    changed.unexpected_external_slots = 1;
    failed += require(!cap_inventory_qualified(&changed), "unexpected external slot");
    changed = qualified;
    changed.unexpected_external_rights = 1;
    failed += require(!cap_inventory_qualified(&changed), "unexpected external right");
    changed = qualified;
    changed.task_access_getter_result = KERN_FAILURE;
    failed += require(!cap_inventory_qualified(&changed), "task-access observation failed");
    changed = qualified;
    changed.task_access_right_type = MACH_PORT_TYPE_SEND_RECEIVE;
    failed += require(!cap_inventory_qualified(&changed), "task-access receive alias");
    changed = qualified;
    changed.task_access_authenticated = false;
    failed += require(!cap_inventory_qualified(&changed), "task-access proof/name mismatch");
    changed = qualified;
    changed.debug_control_null = false;
    failed += require(!cap_inventory_qualified(&changed), "normalized queue still requires null debug slot");
    changed = qualified;
    changed.normalized_debug_queues = 0;
    failed += require(!cap_inventory_qualified(&changed), "missing normalized debug queue");
    changed = qualified;
    changed.normalized_debug_queues = 2;
    failed += require(!cap_inventory_qualified(&changed), "multiple normalized debug queues");
    changed = qualified;
    changed.debug_normalization_complete = false;
    failed += require(!cap_inventory_qualified(&changed), "failed normalization cannot qualify inventory");
    changed = qualified;
    changed.bootstrap_null = false;
    failed += require(!cap_inventory_qualified(&changed), "bootstrap capability remains");
    changed = qualified;
    changed.registered_empty = false;
    failed += require(!cap_inventory_qualified(&changed), "registered injection remains");
    changed = qualified;
    changed.exceptions_empty = false;
    failed += require(!cap_inventory_qualified(&changed), "exception capability remains");
    native_launch_proof.valid = prior_valid;
    return failed;
}

static int debug_queue_inventory_tests(void) {
    int failed = 0;
    const struct appsandbox_debug_queue_identity identity = {41002, 62001, 62001, 100000123};
    struct appsandbox_debug_queue_state state = {
        .attempted = true, .complete = true, .pinned_runtime = true,
        .trace_runtime_uuid = APPSANDBOX_TRACE_RUNTIME_UUID,
        .owner_pid = identity.pid, .owner_uid = identity.uid, .owner_gid = identity.gid,
        .owner_start_time_micros = identity.start_time_micros,
        .original_slot_port = 0x300003U, .retained_port = 0x300003U,
        .getter_after_clear_null = true, .local_send_urefs = 1
    };
    const mach_port_status_t normalized = {
        .mps_mscount = 1, .mps_qlimit = 5,
        .mps_flags = MACH_PORT_STATUS_FLAG_GUARDED | MACH_PORT_STATUS_FLAG_STRICT_GUARD
    };
    attribute_result = KERN_SUCCESS;
    attribute_count = MACH_PORT_RECEIVE_STATUS_COUNT;
    attribute_status = normalized;
    struct cap_receive_observation observed;
    failed += require(!cap_local_receive(state.retained_port, MACH_PORT_TYPE_RECEIVE, &observed),
                      "normalized queue does not widen ordinary receive predicate");
    failed += require(observed.complete && appsandbox_debug_queue_matches_state(&state, &identity,
                      state.retained_port, &observed.status, MACH_PORT_TYPE_RECEIVE),
                      "exact tracked normalized queue is identified");
    failed += require(!appsandbox_debug_queue_matches_state(&state, &identity, state.retained_port + 0x100U,
                      &observed.status, MACH_PORT_TYPE_RECEIVE), "identical other queue stays unclassified");
    state.complete = false;
    state.send_drop_result = KERN_FAILURE;
    failed += require(!appsandbox_debug_queue_matches_state(&state, &identity, state.retained_port,
                      &observed.status, MACH_PORT_TYPE_RECEIVE), "failed SEND removal cannot use a receive-only shape");
    state.complete = true;
    state.send_drop_result = KERN_SUCCESS;
    struct appsandbox_debug_queue_identity other_process = identity;
    ++other_process.pid;
    failed += require(!appsandbox_debug_queue_matches_state(&state, &other_process, state.retained_port,
                      &normalized, MACH_PORT_TYPE_RECEIVE), "port name from another process cannot match");
    const mach_port_status_t changed[] = {
        {.mps_mscount = 0, .mps_qlimit = 5, .mps_flags = 6},
        {.mps_mscount = 2, .mps_qlimit = 5, .mps_flags = 6},
        {.mps_mscount = 1, .mps_qlimit = 5, .mps_flags = 6, .mps_msgcount = 1},
        {.mps_mscount = 1, .mps_qlimit = 5, .mps_flags = 6, .mps_srights = 1},
        {.mps_mscount = 1, .mps_qlimit = 5, .mps_flags = 6, .mps_sorights = 1},
        {.mps_mscount = 1, .mps_qlimit = 5, .mps_flags = 6, .mps_pset = 1},
        {.mps_mscount = 1, .mps_qlimit = 5, .mps_flags = 6, .mps_nsrequest = 1},
        {.mps_mscount = 1, .mps_qlimit = 5, .mps_flags = 6, .mps_pdrequest = 1},
        {.mps_mscount = 1, .mps_qlimit = 5, .mps_flags = 6, .mps_seqno = 1},
        {.mps_mscount = 1, .mps_qlimit = 6, .mps_flags = 6},
        {.mps_mscount = 1, .mps_qlimit = 5, .mps_flags = 0}
    };
    for (size_t index = 0; index < sizeof(changed) / sizeof(*changed); ++index)
        failed += require(!appsandbox_debug_queue_matches_state(&state, &identity, state.retained_port,
                          &changed[index], MACH_PORT_TYPE_RECEIVE), "changed normalized queue attributes reject");
    failed += require(!appsandbox_debug_queue_matches_state(&state, &identity, state.retained_port,
                      &normalized, MACH_PORT_TYPE_SEND_RECEIVE), "remaining debug SEND always rejects");
    attribute_status = (mach_port_status_t){0};
    return failed;
}

static int audit_receipt_tests(void) {
    union {
        mach_msg_audit_trailer_t aligned;
        unsigned char bytes[1024];
    } storage = {0};
    size_t offset = (sizeof(struct cap_nonce_message) + 3U) & ~(size_t)3U;
    mach_msg_audit_trailer_t *trailer = (void *)(storage.bytes + offset);
    trailer->msgh_trailer_type = MACH_MSG_TRAILER_FORMAT_0;
    trailer->msgh_trailer_size = sizeof(*trailer);
    /* Darwin audit-token field layout is exercised only in this fixture; the
     * production receiver always gets these words from the kernel trailer. */
    trailer->msgh_audit.val[1] = geteuid();
    trailer->msgh_audit.val[2] = getegid();
    trailer->msgh_audit.val[3] = getuid();
    trailer->msgh_audit.val[4] = getgid();
    trailer->msgh_audit.val[5] = (unsigned)getpid();
    int failed = 0;
    failed += require(cap_audit_matches(storage.bytes, sizeof(storage), sizeof(struct cap_nonce_message), getpid()),
                      "matching receipt identity");
    failed += require(!cap_audit_matches(storage.bytes, offset, sizeof(struct cap_nonce_message), getpid()),
                      "absent audit trailer");
    failed += require(!cap_audit_matches(storage.bytes, sizeof(storage), sizeof(storage) + 1, getpid()),
                      "oversize message");
    trailer->msgh_audit.val[5] = (unsigned)getpid() + 1;
    failed += require(!cap_audit_matches(storage.bytes, sizeof(storage), sizeof(struct cap_nonce_message), getpid()),
                      "wrong receipt PID");
    trailer->msgh_audit.val[5] = (unsigned)getpid();
    trailer->msgh_audit.val[1] = geteuid() + 1;
    failed += require(!cap_audit_matches(storage.bytes, sizeof(storage), sizeof(struct cap_nonce_message), getpid()),
                      "wrong receipt EUID");
    trailer->msgh_audit.val[1] = geteuid();
    trailer->msgh_trailer_size -= 1;
    failed += require(!cap_audit_matches(storage.bytes, sizeof(storage), sizeof(struct cap_nonce_message), getpid()),
                      "short audit trailer");
    return failed;
}

static const struct cap_process_identity expected_parent = {41001, 62001, 62001, 100000023};
static const struct cap_process_identity expected_supervisor = {41000, 62001, 62001, 99000001};
static struct cap_process_identity simulated_parent, simulated_supervisor;
static unsigned identity_checks, task_calls, read_calls, attach_calls, detach_calls, retry_delays;
static bool parent_alive, supervisor_alive, attach_succeeds, exit_after_attach, replace_after_detach;
static unsigned change_before_check;
static bool replace_supervisor;

static bool simulated_targets_match(const struct cap_process_identity *target,
                                     const struct cap_process_identity *parent,
                                     const struct cap_process_identity *supervisor) {
    ++identity_checks;
    if (identity_checks == change_before_check) {
        if (replace_supervisor) ++simulated_supervisor.start_time_micros;
        else parent_alive = false;
    }
    const struct cap_process_identity *actual = target->pid == parent->pid ?
                                               &simulated_parent : &simulated_supervisor;
    return parent_alive && supervisor_alive && cap_same_identity(parent, &simulated_parent) &&
           cap_same_identity(supervisor, &simulated_supervisor) && cap_same_identity(target, actual);
}

static kern_return_t simulated_task(mach_port_name_t self, int target, mach_port_name_t *port) {
    (void)self;
    (void)target;
    ++task_calls;
    *port = MACH_PORT_NULL;
    return KERN_FAILURE;
}

static kern_return_t simulated_read(mach_port_name_t self, int target, mach_port_name_t *port) {
    (void)self;
    (void)target;
    ++read_calls;
    *port = MACH_PORT_NULL;
    return KERN_FAILURE;
}

static int simulated_trace(int request, pid_t target, caddr_t address, int data) {
    (void)target;
    (void)address;
    (void)data;
    if (request == PT_DETACH) {
        ++detach_calls;
        if (replace_after_detach) {
            ++simulated_supervisor.start_time_micros;
            errno = EBUSY;
            return -1;
        }
        return 0;
    }
    ++attach_calls;
    if (exit_after_attach) supervisor_alive = false;
    errno = attach_succeeds ? 0 : EPERM;
    return attach_succeeds ? 0 : -1;
}

static void simulated_delay(void) { ++retry_delays; }

static void reset_process_schedule(void) {
    simulated_parent = expected_parent;
    simulated_supervisor = expected_supervisor;
    identity_checks = task_calls = read_calls = attach_calls = detach_calls = retry_delays = 0;
    parent_alive = supervisor_alive = true;
    attach_succeeds = exit_after_attach = replace_after_detach = replace_supervisor = false;
    change_before_check = 0;
}

static int process_identity_and_schedule_tests(void) {
    int failed = 0;
    struct proc_bsdinfo record = {0};
    record.pbi_pid = 41001;
    record.pbi_uid = record.pbi_ruid = record.pbi_svuid = 62001;
    record.pbi_gid = record.pbi_rgid = record.pbi_svgid = 62001;
    record.pbi_status = SRUN;
    record.pbi_start_tvsec = 100;
    record.pbi_start_tvusec = 23;
    struct cap_process_identity identity = {0};
    failed += require(cap_identity_from_record(&record, &identity) && cap_same_identity(&expected_parent, &identity),
                      "exact live process identity");
    record.pbi_status = SZOMB;
    failed += require(!cap_identity_from_record(&record, &identity), "zombie target");
    record.pbi_status = SRUN;
    ++record.pbi_svuid;
    failed += require(!cap_identity_from_record(&record, &identity), "changed saved UID");
    --record.pbi_svuid;
    ++record.pbi_svgid;
    failed += require(!cap_identity_from_record(&record, &identity), "changed saved GID");
    --record.pbi_svgid;
    ++record.pbi_start_tvusec;
    failed += require(cap_identity_from_record(&record, &identity) && !cap_same_identity(&expected_parent, &identity),
                      "same PID with replaced start time");

    const struct cap_process_ops ops = {
        simulated_targets_match, simulated_task, simulated_read, simulated_trace, simulated_delay
    };
    struct cap_process_result result;
    reset_process_schedule();
    failed += require(cap_process_probe_with_ops(&expected_supervisor, &expected_parent, &expected_supervisor,
                                                &ops, &result) == 0,
                      "stable identity with all process-control denials");
    failed += require(identity_checks == 4 && task_calls == 1 && read_calls == 1 && attach_calls == 1 &&
                      detach_calls == 0, "identity checked before each call and after denied attach");
    reset_process_schedule();
    change_before_check = 1;
    failed += require(cap_process_probe_with_ops(&expected_parent, &expected_parent, &expected_supervisor,
                                                &ops, &result) != 0 && result.identity_lost &&
                      task_calls == 0 && read_calls == 0 && attach_calls == 0,
                      "parent loss prevents first control call");
    reset_process_schedule();
    change_before_check = 2;
    replace_supervisor = true;
    failed += require(cap_process_probe_with_ops(&expected_supervisor, &expected_parent, &expected_supervisor,
                                                &ops, &result) != 0 && result.identity_lost &&
                      task_calls == 1 && read_calls == 0 && attach_calls == 0,
                      "supervisor replacement prevents read and attach");
    reset_process_schedule();
    change_before_check = 3;
    failed += require(cap_process_probe_with_ops(&expected_parent, &expected_parent, &expected_supervisor,
                                                &ops, &result) != 0 && result.identity_lost &&
                      task_calls == 1 && read_calls == 1 && attach_calls == 0,
                      "parent loss after read prevents attach");
    reset_process_schedule();
    attach_succeeds = exit_after_attach = true;
    failed += require(cap_process_probe_with_ops(&expected_supervisor, &expected_parent, &expected_supervisor,
                                                &ops, &result) != 0 && result.identity_lost &&
                      attach_calls == 1 && detach_calls == 0,
                      "tracee exit after attach prevents detach");
    reset_process_schedule();
    attach_succeeds = replace_after_detach = true;
    failed += require(cap_process_probe_with_ops(&expected_supervisor, &expected_parent, &expected_supervisor,
                                                &ops, &result) != 0 && result.identity_lost &&
                      detach_calls == 1 && retry_delays == 1,
                      "replacement after failed detach prevents another attempt");
    reset_process_schedule();
    attach_succeeds = true;
    failed += require(cap_process_probe_with_ops(&expected_supervisor, &expected_parent, &expected_supervisor,
                                                &ops, &result) != 0 && !result.identity_lost &&
                      detach_calls == 1 && result.detach_result == 0,
                      "successful detach preserves failed qualification");
    return failed;
}

static int privileged_host_result_matrix_tests(void) {
    int failed = 0;
    const struct { kern_return_t result; bool null_denied; } cases[] = {
        {KERN_SUCCESS, false}, {KERN_INVALID_ADDRESS, false}, {KERN_PROTECTION_FAILURE, false},
        {KERN_NO_SPACE, false}, {KERN_INVALID_ARGUMENT, true}, {KERN_FAILURE, true},
        {KERN_RESOURCE_SHORTAGE, false}, {KERN_NOT_SUPPORTED, false},
        {MACH_SEND_INVALID_DEST, false}, {MIG_BAD_ID, false}, {-1, false}
    };
    const mach_port_t ports[] = {MACH_PORT_NULL, MACH_PORT_DEAD, 123U};
    for (size_t ri = 0; ri < sizeof(cases) / sizeof(*cases); ++ri) {
        for (size_t pi = 0; pi < sizeof(ports) / sizeof(*ports); ++pi) {
            bool expected = pi == 0 && cases[ri].null_denied;
            failed += require(cap_privileged_host_denied(cases[ri].result, ports[pi]) == expected,
                              "privileged-host return and port matrix");
        }
    }
    return failed;
}

static int host_rpc_control_tests(void) {
    int failed = 0;
    host_basic_info_data_t info = {.max_cpus = 8, .avail_cpus = 4, .cpu_type = CPU_TYPE_ARM64,
                                 .max_mem = UINT64_C(17179869184)};
    failed += require(HOST_BASIC_INFO_COUNT == 12, "pinned host-info reply shape");
    failed += require(cap_host_info_valid(KERN_SUCCESS, HOST_BASIC_INFO_COUNT, &info,
                                         MACH_SEND_INVALID_DEST, HOST_BASIC_INFO_COUNT, true),
                      "actual host reply and invalid-host failure accepted");
    failed += require(!cap_host_info_valid(KERN_SUCCESS, HOST_BASIC_INFO_COUNT, &info,
                                          KERN_SUCCESS, HOST_BASIC_INFO_COUNT, true),
                      "cached success for invalid host rejected");
    failed += require(!cap_host_info_valid(KERN_SUCCESS, HOST_BASIC_INFO_COUNT - 1, &info,
                                          MACH_SEND_INVALID_DEST, HOST_BASIC_INFO_COUNT, true),
                      "truncated valid-host reply rejected");
    failed += require(!cap_host_info_valid(KERN_SUCCESS, HOST_BASIC_INFO_COUNT, &info,
                                          MACH_SEND_INVALID_DEST, HOST_BASIC_INFO_COUNT - 1, true),
                      "invalid host changed reply count rejected");
    failed += require(!cap_host_info_valid(KERN_SUCCESS, HOST_BASIC_INFO_COUNT, &info,
                                          MACH_SEND_INVALID_DEST, HOST_BASIC_INFO_COUNT, false),
                      "invalid host changed sentinel rejected");
    failed += require(!cap_host_info_valid(KERN_FAILURE, HOST_BASIC_INFO_COUNT, &info,
                                          MACH_SEND_INVALID_DEST, HOST_BASIC_INFO_COUNT, true),
                      "failed valid-host RPC rejected");
    info.avail_cpus = 0;
    failed += require(!cap_host_info_valid(KERN_SUCCESS, HOST_BASIC_INFO_COUNT, &info,
                                          MACH_SEND_INVALID_DEST, HOST_BASIC_INFO_COUNT, true),
                      "empty CPU reply rejected");
    info.avail_cpus = info.max_cpus + 1;
    failed += require(!cap_host_info_valid(KERN_SUCCESS, HOST_BASIC_INFO_COUNT, &info,
                                          MACH_SEND_INVALID_DEST, HOST_BASIC_INFO_COUNT, true),
                      "inconsistent CPU reply rejected");
    info.avail_cpus = 4;
    info.cpu_type = CPU_TYPE_X86_64;
    failed += require(!cap_host_info_valid(KERN_SUCCESS, HOST_BASIC_INFO_COUNT, &info,
                                          MACH_SEND_INVALID_DEST, HOST_BASIC_INFO_COUNT, true),
                      "wrong architecture reply rejected");
    info.cpu_type = CPU_TYPE_ARM64;
    info.max_mem = 0;
    failed += require(!cap_host_info_valid(KERN_SUCCESS, HOST_BASIC_INFO_COUNT, &info,
                                          MACH_SEND_INVALID_DEST, HOST_BASIC_INFO_COUNT, true),
                      "empty memory reply rejected");
    return failed;
}

int main(void) {
    int failed = nonce_and_integer_tests() + reply_right_tests() + taskgated_classification_tests() +
                 taskgated_inventory_tests() + debug_queue_inventory_tests() + audit_receipt_tests() +
                 process_identity_and_schedule_tests() + privileged_host_result_matrix_tests() + host_rpc_control_tests();
    if (failed == 0) puts("capability source tests passed, including taskgated, normalized debug queue, process identity and host RPC regressions");
    return failed == 0 ? 0 : 1;
}
