// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

/* These source tests exercise the installed parser, receive-right guard and
 * special-slot rules with simulated Mach replies. The coordinator separately
 * runs the signed dedicated-UID probe to obtain OS assurance receipts. */
#define APPSANDBOX_CAPABILITY_SOURCE_TEST 1
#define mach_port_get_attributes capability_test_get_attributes
#define task_get_special_port capability_test_get_special_port
#define task_set_special_port capability_test_set_special_port
#define mach_port_type capability_test_port_type
#define mach_port_deallocate capability_test_deallocate
#include "../src/assurance_capabilities.c"
#undef mach_port_get_attributes
#undef task_get_special_port
#undef task_set_special_port
#undef mach_port_type
#undef mach_port_deallocate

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

/* One simulated special slot. A successful clear stores slot_after_clear, so a
 * kernel that reports success but keeps a right can be modelled. */
static kern_return_t slot_get_result, slot_set_result, slot_type_result;
static mach_port_t slot_port, slot_after_clear;
static mach_port_type_t slot_type;
static unsigned slot_gets, slot_sets, slot_type_calls, slot_releases;

kern_return_t capability_test_get_special_port(task_inspect_t task, int selector, mach_port_t *port) {
    (void)task;
    (void)selector;
    ++slot_gets;
    *port = slot_port;
    return slot_get_result;
}

kern_return_t capability_test_set_special_port(task_t task, int selector, mach_port_t port) {
    (void)task;
    (void)selector;
    ++slot_sets;
    if (port != MACH_PORT_NULL) return KERN_INVALID_RIGHT;
    if (slot_set_result == KERN_SUCCESS) slot_port = slot_after_clear;
    return slot_set_result;
}

kern_return_t capability_test_port_type(ipc_space_t task, mach_port_name_t name, mach_port_type_t *type) {
    (void)task;
    (void)name;
    ++slot_type_calls;
    *type = slot_type;
    return slot_type_result;
}

kern_return_t capability_test_deallocate(ipc_space_t task, mach_port_name_t name) {
    (void)task;
    (void)name;
    ++slot_releases;
    return KERN_SUCCESS;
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
    attribute_count = MACH_PORT_RECEIVE_STATUS_COUNT;
    const mach_port_type_t owned_types[] = {MACH_PORT_TYPE_RECEIVE, MACH_PORT_TYPE_SEND_RECEIVE};
    /* Make-send count, sequence, limit and guard flags are not part of
     * ownership. */
    const mach_port_status_t local_shapes[] = {
        {0},
        {.mps_mscount = 2, .mps_seqno = 7, .mps_qlimit = 1, .mps_flags = 0},
    };
    const struct { mach_port_status_t status; const char *name; } not_local[] = {
        {{.mps_msgcount = 1}, "queued message"},
        {{.mps_sorights = 1}, "send-once right outstanding"},
        {{.mps_pset = 1}, "port-set membership"},
        {{.mps_nsrequest = 1}, "no-senders request"},
        {{.mps_pdrequest = 1}, "port-destroyed request"},
        {{.mps_srights = 1, .mps_mscount = 1, .mps_msgcount = 1}, "own SEND with queued message"},
    };
    for (size_t ti = 0; ti < sizeof(owned_types) / sizeof(*owned_types); ++ti) {
        for (size_t si = 0; si < sizeof(local_shapes) / sizeof(*local_shapes); ++si) {
            attribute_status = local_shapes[si];
            failed += require(cap_local_receive(123, owned_types[ti], &observed), "empty owned receive is local");
            failed += require(observed.queried && observed.complete && observed.result == KERN_SUCCESS &&
                              observed.count == MACH_PORT_RECEIVE_STATUS_COUNT, "complete receive observation");
        }
        for (size_t ni = 0; ni < sizeof(not_local) / sizeof(*not_local); ++ni) {
            attribute_status = not_local[ni].status;
            failed += require(!cap_local_receive(123, owned_types[ti], &observed), not_local[ni].name);
        }
        attribute_status = (mach_port_status_t){0};
        attribute_result = KERN_FAILURE;
        failed += require(!cap_local_receive(123, owned_types[ti], &observed), "attribute failure");
        failed += require(observed.queried && !observed.complete && observed.result == KERN_FAILURE,
                          "failed attributes are recorded as incomplete");
        attribute_result = KERN_SUCCESS;
        attribute_count = MACH_PORT_RECEIVE_STATUS_COUNT - 1;
        failed += require(!cap_local_receive(123, owned_types[ti], &observed), "short attributes");
        failed += require(observed.queried && !observed.complete && observed.count == MACH_PORT_RECEIVE_STATUS_COUNT - 1,
                          "truncated attributes are recorded as incomplete");
        attribute_count = MACH_PORT_RECEIVE_STATUS_COUNT;
    }
    /* A runtime queue with its own SEND, such as libtrace's, is local while it
     * stays empty and unregistered. Without a SEND in this space, a sender is
     * another task's channel. */
    const mach_port_status_t sender = {.mps_srights = 1, .mps_mscount = 1, .mps_qlimit = 5,
        .mps_flags = MACH_PORT_STATUS_FLAG_GUARDED | MACH_PORT_STATUS_FLAG_STRICT_GUARD};
    attribute_status = sender;
    failed += require(cap_local_receive(123, MACH_PORT_TYPE_SEND_RECEIVE, &observed),
                      "RECEIVE|SEND with its own sender is local");
    failed += require(!cap_local_receive(123, MACH_PORT_TYPE_RECEIVE, &observed) && observed.complete,
                      "RECEIVE-only with an outside sender is not local");
    attribute_status = (mach_port_status_t){.mps_srights = 1};
    failed += require(!cap_local_receive(123, MACH_PORT_TYPE_RECEIVE, &observed),
                      "RECEIVE-only with any sender is not local");
    attribute_status = (mach_port_status_t){0};
    const mach_port_type_t foreign_types[] = {
        0, MACH_PORT_TYPE_SEND, MACH_PORT_TYPE_SEND_ONCE, MACH_PORT_TYPE_DEAD_NAME, MACH_PORT_TYPE_PORT_SET,
        MACH_PORT_TYPE_RECEIVE | MACH_PORT_TYPE_SEND_ONCE, MACH_PORT_TYPE_RECEIVE | MACH_PORT_TYPE_DNREQUEST,
        MACH_PORT_TYPE_SEND_RECEIVE | MACH_PORT_TYPE_DNREQUEST, MACH_PORT_TYPE_SEND | MACH_PORT_TYPE_DNREQUEST
    };
    unsigned calls = attribute_calls;
    for (size_t index = 0; index < sizeof(foreign_types) / sizeof(*foreign_types); ++index) {
        failed += require(!cap_local_receive(123, foreign_types[index], &observed), "right without plain ownership");
        failed += require(!observed.queried && !observed.complete && observed.count == 0,
                          "unqueried rights retain no receive observation");
    }
    failed += require(attribute_calls == calls, "unowned rights never passed to receive getter");
    return failed;
}

static void reset_slot(mach_port_t port, mach_port_type_t type) {
    slot_get_result = slot_set_result = slot_type_result = KERN_SUCCESS;
    slot_port = port;
    slot_after_clear = MACH_PORT_NULL;
    slot_type = type;
    slot_gets = slot_sets = slot_type_calls = slot_releases = 0;
}

/* Slot 10 is cleared by ownership alone: a right this task receives on is
 * cleared in either mode without inspecting its queue. Any other right there
 * is foreign, cleared in normal mode and fatal in require_empty mode. */
static int debug_slot_ownership_tests(void) {
    int failed = 0;
    const mach_port_t name = 0x300003U;
    const mach_port_type_t owned_types[] = {MACH_PORT_TYPE_SEND_RECEIVE, MACH_PORT_TYPE_RECEIVE};
    for (size_t index = 0; index < sizeof(owned_types) / sizeof(*owned_types); ++index) {
        for (int mode = 0; mode < 2; ++mode) {
            reset_slot(name, owned_types[index]);
            failed += require(normalize_special_port(TASK_DEBUG_CONTROL_PORT, mode == 1) == 0 &&
                              slot_sets == 1 && slot_gets == 2 && slot_releases == 1 && slot_port == MACH_PORT_NULL,
                              "owned debug receive right is cleared and the getter reference released");
        }
    }
    reset_slot(name, MACH_PORT_TYPE_SEND);
    failed += require(normalize_special_port(TASK_DEBUG_CONTROL_PORT, true) != 0 && slot_sets == 0 &&
                      slot_releases == 1, "SEND-only debug slot fails in require_empty mode");
    reset_slot(name, MACH_PORT_TYPE_SEND);
    failed += require(normalize_special_port(TASK_DEBUG_CONTROL_PORT, false) == 0 && slot_sets == 1 &&
                      slot_port == MACH_PORT_NULL, "SEND-only debug slot is cleared in normal mode");
    const mach_port_type_t foreign_types[] = {MACH_PORT_TYPE_DEAD_NAME, MACH_PORT_TYPE_SEND_ONCE, 0};
    for (size_t index = 0; index < sizeof(foreign_types) / sizeof(*foreign_types); ++index) {
        reset_slot(name, foreign_types[index]);
        failed += require(normalize_special_port(TASK_DEBUG_CONTROL_PORT, true) != 0 && slot_sets == 0,
                          "unowned debug slot right fails in require_empty mode");
    }
    reset_slot(name, MACH_PORT_TYPE_SEND_RECEIVE);
    slot_type_result = KERN_INVALID_NAME;
    failed += require(normalize_special_port(TASK_DEBUG_CONTROL_PORT, true) != 0 && slot_sets == 0,
                      "failed type query never proves ownership");
    reset_slot(MACH_PORT_DEAD, MACH_PORT_TYPE_SEND_RECEIVE);
    failed += require(normalize_special_port(TASK_DEBUG_CONTROL_PORT, true) != 0 && slot_type_calls == 0 &&
                      slot_sets == 0, "dead debug slot name is never typed or owned");
    reset_slot(MACH_PORT_NULL, MACH_PORT_TYPE_SEND_RECEIVE);
    failed += require(normalize_special_port(TASK_DEBUG_CONTROL_PORT, true) == 0 && slot_type_calls == 0 &&
                      slot_sets == 0, "null debug slot needs no clear");
    reset_slot(name, MACH_PORT_TYPE_SEND_RECEIVE);
    slot_set_result = KERN_INVALID_ARGUMENT;
    failed += require(normalize_special_port(TASK_DEBUG_CONTROL_PORT, true) != 0, "failed debug slot clear");
    reset_slot(name, MACH_PORT_TYPE_SEND_RECEIVE);
    slot_after_clear = name;
    failed += require(normalize_special_port(TASK_DEBUG_CONTROL_PORT, true) != 0 && slot_sets == 1,
                      "owned right that survives a clear fails without another clear");
    reset_slot(name, MACH_PORT_TYPE_SEND_RECEIVE);
    slot_get_result = KERN_FAILURE;
    failed += require(normalize_special_port(TASK_DEBUG_CONTROL_PORT, true) != 0, "failed debug slot getter");
    reset_slot(MACH_PORT_NULL, 0);
    slot_get_result = KERN_INVALID_ARGUMENT;
    failed += require(normalize_special_port(TASK_DEBUG_CONTROL_PORT, true) != 0,
                      "only the resource slot may be absent");
    reset_slot(name, MACH_PORT_TYPE_SEND_RECEIVE);
    failed += require(normalize_special_port(TASK_BOOTSTRAP_PORT, true) != 0 && slot_type_calls == 0 &&
                      slot_sets == 0, "ownership never exempts another slot");
    reset_slot(name, MACH_PORT_TYPE_SEND);
    failed += require(normalize_special_port(TASK_BOOTSTRAP_PORT, false) == 0 && slot_sets == 1,
                      "foreign bootstrap slot is cleared in normal mode");
    return failed;
}

/* KERN_INVALID_ARGUMENT with no right means this kernel has no resource slot,
 * on any build. Any other getter error fails. */
static int resource_slot_tests(void) {
    int failed = 0;
    const struct { kern_return_t result; mach_port_t port; bool accepted; } cases[] = {
        {KERN_INVALID_ARGUMENT, MACH_PORT_NULL, true}, {KERN_SUCCESS, MACH_PORT_NULL, true},
        {KERN_INVALID_ARGUMENT, 0x400003U, false}, {KERN_FAILURE, MACH_PORT_NULL, false},
        {KERN_NOT_SUPPORTED, MACH_PORT_NULL, false}, {KERN_INVALID_TASK, MACH_PORT_NULL, false},
        {KERN_PROTECTION_FAILURE, MACH_PORT_NULL, false}
    };
    for (size_t index = 0; index < sizeof(cases) / sizeof(*cases); ++index) {
        for (int mode = 0; mode < 2; ++mode) {
            reset_slot(cases[index].port, MACH_PORT_TYPE_SEND);
            slot_get_result = cases[index].result;
            failed += require((normalize_special_port(TASK_RESOURCE_NOTIFY_PORT, mode == 1) == 0) ==
                              cases[index].accepted && slot_sets == 0, "resource slot getter result matrix");
        }
    }
    failed += require(resource_slot_absent(TASK_RESOURCE_NOTIFY_PORT, KERN_INVALID_ARGUMENT, MACH_PORT_NULL),
                      "absent resource slot");
    failed += require(!resource_slot_absent(TASK_DEBUG_CONTROL_PORT, KERN_INVALID_ARGUMENT, MACH_PORT_NULL),
                      "absent debug slot is an error");
    failed += require(!resource_slot_absent(TASK_BOOTSTRAP_PORT, KERN_INVALID_ARGUMENT, MACH_PORT_NULL),
                      "absent bootstrap slot is an error");
    failed += require(!resource_slot_absent(TASK_RESOURCE_NOTIFY_PORT, KERN_SUCCESS, MACH_PORT_NULL),
                      "present resource slot is not absent");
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
    failed += require(!cap_inventory_qualified(&changed), "debug-control slot must be null");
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
    int failed = nonce_and_integer_tests() + reply_right_tests() + debug_slot_ownership_tests() +
                 resource_slot_tests() + taskgated_classification_tests() + taskgated_inventory_tests() +
                 audit_receipt_tests() + process_identity_and_schedule_tests() +
                 privileged_host_result_matrix_tests() + host_rpc_control_tests();
    if (failed == 0) puts("capability source tests passed, including receive ownership, special slots, taskgated, process identity and host RPC regressions");
    return failed == 0 ? 0 : 1;
}
