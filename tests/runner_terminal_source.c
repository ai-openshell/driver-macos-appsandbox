// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

/* These source tests run the runner's stdio contracts and signal sets against
 * real pseudo-terminals and pipes. Renaming the entry point skips the account
 * and launch-proof checks, which only a dedicated UID under the installed
 * helper can pass. Each case runs in a fresh child because it changes the
 * session, process group and standard descriptors. */
#define main native_runner_entry_point
#include "../src/runner.c"
#undef main

#include <assert.h>
#include <sys/ioctl.h>
#include <util.h>

enum stdio_case {
    CASE_PIPES,
    CASE_CONTROLLING_LEADER,
    CASE_CONTROLLING_HELPER,
    CASE_HELPER_OWN_GROUP,
    CASE_NOT_CONTROLLING,
    CASE_WRITE_ONLY_STDOUT,
    CASE_STDERR_NULL,
};

/* Exit status bit 0: terminal check as runner; bit 1: terminal check as
 * helper; bit 2: pipe check. A set bit means the check accepted. */
static int checks(void) {
    return (require_terminal_stdio(false) == 0 ? 1 : 0) | (require_terminal_stdio(true) == 0 ? 2 : 0) |
           (require_pipe_stdio() == 0 ? 4 : 0);
}

static int wait_status(pid_t child) {
    int status;
    while (waitpid(child, &status, 0) < 0) assert(errno == EINTR);
    assert(WIFEXITED(status));
    return WEXITSTATUS(status);
}

static void install_terminal(int slave, bool controlling) {
    if (setsid() < 0) _exit(100);
    if (controlling && ioctl(slave, TIOCSCTTY, 0) != 0) _exit(101);
    for (int fd = 0; fd <= 2; ++fd) {
        if (dup2(slave, fd) != fd) _exit(102);
    }
}

static int run_case(enum stdio_case selected) {
    int master, slave;
    char name[128];
    assert(openpty(&master, &slave, name, NULL, NULL) == 0);
    int pipe_in[2], pipe_out[2];
    assert(pipe(pipe_in) == 0 && pipe(pipe_out) == 0);
    pid_t child = fork();
    assert(child >= 0);
    if (child == 0) {
        close(master);
        switch (selected) {
            case CASE_PIPES:
                if (dup2(pipe_in[0], 0) != 0 || dup2(pipe_out[1], 1) != 1 || dup2(pipe_out[1], 2) != 2) _exit(103);
                _exit(checks());
            case CASE_CONTROLLING_LEADER:
                install_terminal(slave, true);
                _exit(checks());
            case CASE_CONTROLLING_HELPER:
            case CASE_HELPER_OWN_GROUP: {
                install_terminal(slave, true);
                pid_t helper = fork();
                if (helper < 0) _exit(104);
                if (helper == 0) {
                    if (selected == CASE_HELPER_OWN_GROUP && setpgid(0, 0) != 0) _exit(105);
                    _exit(checks());
                }
                _exit(wait_status(helper));
            }
            case CASE_NOT_CONTROLLING:
                install_terminal(slave, false);
                _exit(checks());
            case CASE_WRITE_ONLY_STDOUT: {
                install_terminal(slave, true);
                int write_only = open(name, O_WRONLY | O_NOCTTY);
                if (write_only < 0 || dup2(write_only, 1) != 1) _exit(106);
                _exit(checks());
            }
            case CASE_STDERR_NULL: {
                install_terminal(slave, true);
                int null = open("/dev/null", O_RDWR);
                if (null < 0 || dup2(null, 2) != 2) _exit(107);
                _exit(checks());
            }
        }
        _exit(108);
    }
    close(slave);
    close(pipe_in[0]);
    close(pipe_in[1]);
    close(pipe_out[0]);
    close(pipe_out[1]);
    int result = wait_status(child);
    close(master);
    return result;
}

static void signal_sets(void) {
    sigset_t forwarded, ignored, child_default;
    runner_signal_sets(false, &forwarded, &ignored, &child_default);
    int pipe_forwarded[] = {SIGTERM, SIGINT, SIGHUP, SIGQUIT};
    for (size_t index = 0; index < sizeof(pipe_forwarded) / sizeof(pipe_forwarded[0]); ++index) {
        assert(sigismember(&forwarded, pipe_forwarded[index]) == 1);
        assert(sigismember(&child_default, pipe_forwarded[index]) == 1);
    }
    for (int signal_number = 1; signal_number < NSIG; ++signal_number) assert(sigismember(&ignored, signal_number) == 0);
    assert(sigismember(&child_default, SIGCHLD) == 1);

    runner_signal_sets(true, &forwarded, &ignored, &child_default);
    assert(sigismember(&forwarded, SIGTERM) == 1 && sigismember(&forwarded, SIGHUP) == 1);
    int terminal_generated[] = {SIGINT, SIGQUIT, SIGTSTP, SIGTTIN, SIGTTOU};
    for (size_t index = 0; index < sizeof(terminal_generated) / sizeof(terminal_generated[0]); ++index) {
        /* The terminal already signals the workload; the runner must neither
         * forward these again nor leave its own SIG_IGN in the workload. */
        assert(sigismember(&forwarded, terminal_generated[index]) == 0);
        assert(sigismember(&ignored, terminal_generated[index]) == 1);
        assert(sigismember(&child_default, terminal_generated[index]) == 1);
    }
    assert(sigismember(&child_default, SIGTERM) == 1 && sigismember(&child_default, SIGHUP) == 1);
    assert(sigismember(&child_default, SIGCHLD) == 1);
}

static void verbs(void) {
    bool inherited = true, terminal = true;
    assert(exec_verb("exec", &inherited, &terminal) && !inherited && !terminal);
    assert(exec_verb("inherited-exec", &inherited, &terminal) && inherited && !terminal);
    assert(exec_verb("exec-tty", &inherited, &terminal) && !inherited && terminal);
    assert(exec_verb("inherited-exec-tty", &inherited, &terminal) && inherited && terminal);
    assert(!exec_verb("exec-pty", &inherited, &terminal));
    assert(!exec_verb("inherited-preflight", &inherited, &terminal));
    assert(!exec_verb("", &inherited, &terminal));
}

int main(void) {
    verbs();
    signal_sets();
    assert(run_case(CASE_PIPES) == 4);
    /* Only the session leader passes as runner; only its direct child in the
     * leader's foreground group passes as the fixed helper. */
    assert(run_case(CASE_CONTROLLING_LEADER) == 1);
    assert(run_case(CASE_CONTROLLING_HELPER) == 2);
    assert(run_case(CASE_HELPER_OWN_GROUP) == 0);
    assert(run_case(CASE_NOT_CONTROLLING) == 0);
    assert(run_case(CASE_WRITE_ONLY_STDOUT) == 0);
    assert(run_case(CASE_STDERR_NULL) == 0);
    printf("runner terminal source tests passed\n");
    return 0;
}
