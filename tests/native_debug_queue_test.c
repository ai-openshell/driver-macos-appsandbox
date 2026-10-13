// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

#include <assert.h>
#include <stdio.h>

#include "../src/native_debug_queue.h"

/* Every operation is an in-memory fake. The names below never reach Mach, and
 * this executable never calls the native normalizer or native match wrapper. */
enum { MAX_CALLS = 8 };
static const mach_port_t queue_name = 0x1103;
static const mach_port_t other_name = 0x2203;

struct fake_queue {
    struct appsandbox_debug_queue_identity identity;
    struct appsandbox_debug_queue_identity changed_identity;
    unsigned identity_change_at;
    unsigned identity_fail_at;
    bool runtime_pinned;
    mach_port_t slots[MAX_CALLS];
    kern_return_t getter_results[MAX_CALLS];
    kern_return_t clear_result;
    kern_return_t release_result;
    kern_return_t refs_result;
    kern_return_t drop_result;
    mach_port_urefs_t refs;
    struct appsandbox_debug_queue_snapshot snapshots[MAX_CALLS];
    unsigned identity_calls;
    unsigned runtime_calls;
    unsigned getter_calls;
    unsigned clear_calls;
    unsigned type_calls;
    unsigned attribute_calls;
    unsigned release_calls;
    unsigned refs_calls;
    unsigned drop_calls;
    mach_port_t observed_names[MAX_CALLS];
    mach_port_t released_names[MAX_CALLS];
    char trace[128];
    size_t trace_length;
};

static struct fake_queue fake;
static unsigned tests_passed;

static void trace(char operation) {
    assert(fake.trace_length + 1 < sizeof(fake.trace));
    fake.trace[fake.trace_length++] = operation;
    fake.trace[fake.trace_length] = '\0';
}

static mach_port_status_t expected_status(bool send) {
    return (mach_port_status_t){
        .mps_srights = send,
        .mps_mscount = 1,
        .mps_qlimit = 5,
        .mps_flags = MACH_PORT_STATUS_FLAG_GUARDED | MACH_PORT_STATUS_FLAG_STRICT_GUARD,
    };
}

static void reset_fake(void) {
    fake = (struct fake_queue){
        .identity = {42, 501, 20, UINT64_C(1700000000123456)},
        .runtime_pinned = true,
        .refs = 1,
    };
    fake.changed_identity = fake.identity;
    fake.changed_identity.pid += 1;
    fake.slots[0] = queue_name;
    for (unsigned index = 0; index < MAX_CALLS; ++index) {
        bool send = index < 2;
        fake.snapshots[index] = (struct appsandbox_debug_queue_snapshot){
            .type_result = KERN_SUCCESS,
            .type = MACH_PORT_TYPE_RECEIVE | (send ? MACH_PORT_TYPE_SEND : 0),
            .attributes_queried = true,
            .attributes_result = KERN_SUCCESS,
            .attributes_count = MACH_PORT_RECEIVE_STATUS_COUNT,
            .status = expected_status(send),
        };
    }
}

static bool fake_identity(struct appsandbox_debug_queue_identity *identity) {
    trace('I');
    unsigned call = ++fake.identity_calls;
    if (call == fake.identity_fail_at) return false;
    *identity = call == fake.identity_change_at ? fake.changed_identity : fake.identity;
    return true;
}

static bool fake_runtime(void) {
    trace('P');
    ++fake.runtime_calls;
    return fake.runtime_pinned;
}

static kern_return_t fake_get_special(mach_port_t *name) {
    trace('G');
    assert(fake.getter_calls < MAX_CALLS);
    unsigned call = fake.getter_calls++;
    *name = fake.slots[call];
    return fake.getter_results[call];
}

static kern_return_t fake_clear(void) {
    trace('C');
    ++fake.clear_calls;
    return fake.clear_result;
}

static kern_return_t fake_type(mach_port_t name, mach_port_type_t *type) {
    trace('T');
    assert(fake.type_calls < MAX_CALLS);
    unsigned call = fake.type_calls++;
    fake.observed_names[call] = name;
    assert(name == queue_name);
    *type = fake.snapshots[call].type;
    return fake.snapshots[call].type_result;
}

static kern_return_t fake_attributes(mach_port_t name, mach_port_status_t *status,
                                     mach_msg_type_number_t *count) {
    trace('A');
    assert(name == queue_name);
    assert(fake.type_calls > 0 && fake.type_calls <= MAX_CALLS);
    assert(*count == MACH_PORT_RECEIVE_STATUS_COUNT);
    ++fake.attribute_calls;
    const struct appsandbox_debug_queue_snapshot *snapshot = &fake.snapshots[fake.type_calls - 1];
    *status = snapshot->status;
    *count = snapshot->attributes_count;
    return snapshot->attributes_result;
}

static kern_return_t fake_release(mach_port_t name) {
    trace('L');
    assert(fake.release_calls < MAX_CALLS);
    assert(name == queue_name || name == other_name);
    fake.released_names[fake.release_calls++] = name;
    return fake.release_result;
}

static kern_return_t fake_refs(mach_port_t name, mach_port_urefs_t *refs) {
    trace('R');
    assert(name == queue_name);
    ++fake.refs_calls;
    *refs = fake.refs;
    return fake.refs_result;
}

static kern_return_t fake_drop(mach_port_t name) {
    trace('D');
    assert(name == queue_name);
    ++fake.drop_calls;
    return fake.drop_result;
}

static const struct appsandbox_debug_queue_ops operations = {
    fake_identity, fake_runtime, fake_get_special, fake_clear, fake_type,
    fake_attributes, fake_release, fake_refs, fake_drop,
};

static int normalize(struct appsandbox_debug_queue_state *state) {
    return appsandbox_debug_queue_normalize_with_ops(state, &operations);
}

static bool matches(const struct appsandbox_debug_queue_state *state, mach_port_t name) {
    mach_port_status_t status = expected_status(false);
    return appsandbox_debug_queue_matches_state(state, &fake.identity, name, &status,
                                                MACH_PORT_TYPE_RECEIVE);
}

/* A failed attempt must not become trusted by retrying against cleaner input.
 * The match check uses pristine attributes so rejection depends on the record. */
static void assert_terminal_failure(struct appsandbox_debug_queue_state *state) {
    assert(state->attempted);
    assert(!state->complete);
    assert(!matches(state, queue_name));
    size_t calls = fake.trace_length;
    assert(normalize(state) == -1);
    assert(fake.trace_length == calls);
    assert(!matches(state, queue_name));
}

static void passed(const char *name) {
    ++tests_passed;
    printf("PASS %s\n", name);
}

static void test_success_and_repeat(void) {
    reset_fake();
    struct appsandbox_debug_queue_state state = {0};
    assert(normalize(&state) == 0);
    assert(state.complete && state.pinned_runtime);
    assert(state.original_slot_port == queue_name && state.retained_port == queue_name);
    assert(state.local_send_urefs == 1 && state.send_drop_result == KERN_SUCCESS);
    assert(state.getter_after_clear_null);
    assert(fake.clear_calls == 1 && fake.release_calls == 1 && fake.drop_calls == 1);
    assert(fake.refs_calls == 1 && fake.released_names[0] == queue_name);
    assert(strcmp(fake.trace, "IPGTACGLTAIRDTAI") == 0);
    assert(matches(&state, queue_name));
    assert(!matches(&state, other_name));
    assert(!matches(&state, MACH_PORT_NULL));
    assert(!matches(&state, MACH_PORT_DEAD));
    assert(normalize(&state) == 0);
    assert(strcmp(fake.trace, "IPGTACGLTAIRDTAIIPGTA") == 0);
    assert(fake.clear_calls == 1 && fake.release_calls == 1 && fake.drop_calls == 1);
    assert(fake.refs_calls == 1 && fake.observed_names[3] == queue_name);
    assert(matches(&state, queue_name));
    passed("success retains exact queue and repeat only validates");

    state.original_slot_port = other_name;
    assert(!matches(&state, queue_name));
    state.original_slot_port = queue_name;
    state.trace_runtime_uuid = "different-runtime";
    assert(!matches(&state, queue_name));
    state.trace_runtime_uuid = NULL;
    assert(!matches(&state, queue_name));
    passed("matching rejects changed provenance and lookalike names");
}

static void test_initial_rejections(void) {
    const mach_port_t empty_names[] = {MACH_PORT_NULL, MACH_PORT_DEAD};
    for (unsigned index = 0; index < sizeof(empty_names) / sizeof(empty_names[0]); ++index) {
        reset_fake();
        fake.slots[0] = empty_names[index];
        struct appsandbox_debug_queue_state state = {0};
        assert(normalize(&state) == -1);
        assert(fake.getter_calls == 1 && fake.type_calls == 0);
        assert(fake.clear_calls == 0 && fake.release_calls == 0 && fake.drop_calls == 0);
        fake.slots[0] = queue_name;
        assert_terminal_failure(&state);
        passed(index == 0 ? "initial null slot is terminal" : "initial dead slot is terminal");
    }
    reset_fake();
    fake.runtime_pinned = false;
    struct appsandbox_debug_queue_state state = {0};
    assert(normalize(&state) == -1);
    assert(strcmp(fake.trace, "IP") == 0 && fake.getter_calls == 0);
    assert_terminal_failure(&state);
    passed("unrecognized runtime rejects before any slot lookup");

    reset_fake();
    fake.identity_fail_at = 1;
    state = (struct appsandbox_debug_queue_state){0};
    assert(normalize(&state) == -1);
    assert(strcmp(fake.trace, "I") == 0);
    assert_terminal_failure(&state);
    passed("unverified identity rejects before runtime and slot lookup");
}

static void test_refs_and_drop(void) {
    const mach_port_urefs_t invalid_refs[] = {0, 2, UINT32_MAX};
    for (unsigned index = 0; index < sizeof(invalid_refs) / sizeof(invalid_refs[0]); ++index) {
        reset_fake();
        fake.refs = invalid_refs[index];
        struct appsandbox_debug_queue_state state = {0};
        assert(normalize(&state) == -1);
        assert(fake.refs_calls == 1 && fake.drop_calls == 0);
        assert(state.local_send_urefs == invalid_refs[index]);
        assert_terminal_failure(&state);
        passed("local send urefs other than one never reach drop");
    }
    reset_fake();
    fake.refs_result = KERN_FAILURE;
    struct appsandbox_debug_queue_state state = {0};
    assert(normalize(&state) == -1);
    assert(fake.refs_calls == 1 && fake.drop_calls == 0);
    assert_terminal_failure(&state);
    passed("failed refs query never reaches drop");

    reset_fake();
    fake.drop_result = KERN_FAILURE;
    state = (struct appsandbox_debug_queue_state){0};
    assert(normalize(&state) == -1);
    assert(fake.drop_calls == 1 && fake.type_calls == 3);
    assert(state.send_drop_result == KERN_FAILURE);
    assert_terminal_failure(&state);
    passed("failed drop rejects even with clean post-drop attributes");
}

static void test_snapshot_rejections(void) {
    const char *names[] = {
        "type failure", "receive missing", "extra right", "attribute failure", "short attributes",
        "long attributes", "queued message", "unexpected send presence", "send-once right",
        "make-send history", "port set", "no-senders request", "destroy request", "sequence number",
        "queue limit", "missing strict guard", "missing guard", "extra status flag",
    };
    /* Observe all three phases: initial provenance, before SEND removal, and
     * after removal. Dirty pre-drop evidence must prevent the mutation. */
    for (unsigned phase = 0; phase < 3; ++phase) {
        for (unsigned kind = 0; kind < sizeof(names) / sizeof(names[0]); ++kind) {
            reset_fake();
            struct appsandbox_debug_queue_snapshot *snapshot = &fake.snapshots[phase];
            switch (kind) {
                case 0: snapshot->type_result = KERN_FAILURE; break;
                case 1: snapshot->type = MACH_PORT_TYPE_SEND; break;
                case 2: snapshot->type |= MACH_PORT_TYPE_DEAD_NAME; break;
                case 3: snapshot->attributes_result = KERN_FAILURE; break;
                case 4: --snapshot->attributes_count; break;
                case 5: ++snapshot->attributes_count; break;
                case 6: snapshot->status.mps_msgcount = 1; break;
                case 7: snapshot->status.mps_srights = phase < 2 ? 0 : 1; break;
                case 8: snapshot->status.mps_sorights = 1; break;
                case 9: snapshot->status.mps_mscount = 0; break;
                case 10: snapshot->status.mps_pset = 1; break;
                case 11: snapshot->status.mps_nsrequest = 1; break;
                case 12: snapshot->status.mps_pdrequest = 1; break;
                case 13: snapshot->status.mps_seqno = 1; break;
                case 14: snapshot->status.mps_qlimit = 6; break;
                case 15: snapshot->status.mps_flags &= ~MACH_PORT_STATUS_FLAG_STRICT_GUARD; break;
                case 16: snapshot->status.mps_flags &= ~MACH_PORT_STATUS_FLAG_GUARDED; break;
                case 17: snapshot->status.mps_flags |= MACH_PORT_STATUS_FLAG_IMP_DONATION; break;
                default: assert(false);
            }
            struct appsandbox_debug_queue_state state = {0};
            assert(normalize(&state) == -1);
            assert(fake.drop_calls == (phase == 2 ? 1U : 0U));
            assert(fake.clear_calls == (phase == 0 ? 0U : 1U));
            assert(fake.release_calls == 1 && fake.released_names[0] == queue_name);
            assert_terminal_failure(&state);
            char label[96];
            int length = snprintf(label, sizeof(label), "phase %u rejects %s", phase, names[kind]);
            assert(length > 0 && (size_t)length < sizeof(label));
            passed(label);
        }
    }
}

static void test_operation_failures(void) {
    for (unsigned kind = 0; kind < 5; ++kind) {
        reset_fake();
        switch (kind) {
            case 0: fake.getter_results[0] = KERN_FAILURE; break;
            case 1: fake.clear_result = KERN_FAILURE; break;
            case 2: fake.getter_results[1] = KERN_FAILURE; break;
            case 3: fake.slots[1] = other_name; break;
            case 4: fake.release_result = KERN_FAILURE; break;
            default: assert(false);
        }
        struct appsandbox_debug_queue_state state = {0};
        assert(normalize(&state) == -1);
        assert(fake.drop_calls == 0 && fake.refs_calls == 0);
        if (kind == 3) {
            assert(fake.release_calls == 2);
            assert(fake.released_names[0] == other_name && fake.released_names[1] == queue_name);
            assert(!state.getter_after_clear_null);
        }
        assert_terminal_failure(&state);
        passed("failed slot or reference operation prevents SEND removal");
    }
}

static void test_owner_changes(void) {
    for (unsigned call = 2; call <= 3; ++call) {
        reset_fake();
        fake.identity_change_at = call;
        struct appsandbox_debug_queue_state state = {0};
        assert(normalize(&state) == -1);
        assert(fake.drop_calls == (call == 3 ? 1U : 0U));
        assert_terminal_failure(&state);
        passed("owner changes during normalization reject trust");
    }
    for (unsigned field = 0; field < 4; ++field) {
        reset_fake();
        struct appsandbox_debug_queue_state state = {0};
        assert(normalize(&state) == 0);
        switch (field) {
            case 0: ++fake.identity.pid; break;
            case 1: ++fake.identity.uid; break;
            case 2: ++fake.identity.gid; break;
            case 3: ++fake.identity.start_time_micros; break;
            default: assert(false);
        }
        assert(!matches(&state, queue_name));
        unsigned getters = fake.getter_calls;
        assert(normalize(&state) == -1);
        assert(fake.getter_calls == getters && fake.drop_calls == 1);
        assert_terminal_failure(&state);
        passed("inherited or changed owner cannot reuse completed record");
    }
}

static void test_repeat_rejections(void) {
    for (unsigned kind = 0; kind < 5; ++kind) {
        reset_fake();
        struct appsandbox_debug_queue_state state = {0};
        assert(normalize(&state) == 0);
        switch (kind) {
            case 0: fake.runtime_pinned = false; break;
            case 1: fake.getter_results[2] = KERN_FAILURE; break;
            case 2: fake.slots[2] = other_name; break;
            case 3: fake.snapshots[3].status.mps_msgcount = 1; break;
            case 4: --fake.snapshots[3].attributes_count; break;
            default: assert(false);
        }
        assert(normalize(&state) == -1);
        assert(fake.clear_calls == 1 && fake.refs_calls == 1 && fake.drop_calls == 1);
        if (kind == 0) assert(fake.getter_calls == 2);
        if (kind == 2) {
            assert(fake.release_calls == 2 && fake.released_names[1] == other_name);
        }
        assert_terminal_failure(&state);
        passed("repeat rejects changed runtime, slot, or queue without another SEND drop");
    }
}

int main(void) {
    test_success_and_repeat();
    test_initial_rejections();
    test_refs_and_drop();
    test_snapshot_rejections();
    test_operation_failures();
    test_owner_changes();
    test_repeat_rejections();
    printf("%u inert debug queue tests passed\n", tests_passed);
    return 0;
}
