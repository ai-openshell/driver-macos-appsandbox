// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

/* These source tests exercise the runner's environment sanitizer without
 * starting the signed runner: protected keys are removed, and an inherited
 * PATH survives only when it is exactly the toolchain PATH. */
#define main runner_main
#include "../src/runner.c"
#undef main

#define CHECK(condition)                                                        \
    do {                                                                        \
        if (!(condition)) {                                                     \
            fprintf(stderr, "%s:%d: check failed: %s\n", __FILE__, __LINE__, #condition); \
            exit(1);                                                            \
        }                                                                       \
    } while (0)

static void clear_environment(void) {
    while (environ[0] != NULL) {
        const char *equals = strchr(environ[0], '=');
        CHECK(equals != NULL);
        char *name = strndup(environ[0], (size_t)(equals - environ[0]));
        CHECK(name != NULL);
        CHECK(unsetenv(name) == 0);
        free(name);
    }
}

static void reset(const char *path) {
    clear_environment();
    if (path != NULL) CHECK(setenv("PATH", path, 1) == 0);
    CHECK(setenv("DYLD_INSERT_LIBRARIES", "/private/tmp/x.dylib", 1) == 0);
    CHECK(setenv("SDKROOT", "/Library/Developer/CommandLineTools/SDKs/MacOSX.sdk", 1) == 0);
}

int main(void) {
    const char *replaced[] = {
        NULL,
        "",
        SYSTEM_PATH,
        "/private/tmp:" SYSTEM_PATH,
        "/Library/Developer/CommandLineTools/usr/bin",
        TOOLCHAIN_PATH ":/private/tmp",
        "/Applications/Xcode.app/Contents/Developer/usr/bin:" SYSTEM_PATH,
    };
    CHECK(strcmp(TOOLCHAIN_PATH, "/Library/Developer/CommandLineTools/usr/bin:/usr/bin:/bin:/usr/sbin:/sbin") == 0);
    reset(TOOLCHAIN_PATH);
    CHECK(sanitize_environment() == 0);
    CHECK(strcmp(getenv("PATH"), TOOLCHAIN_PATH) == 0);
    CHECK(getenv("DYLD_INSERT_LIBRARIES") == NULL);
    CHECK(getenv("SDKROOT") != NULL);
    for (size_t index = 0; index < sizeof(replaced) / sizeof(replaced[0]); ++index) {
        reset(replaced[index]);
        CHECK(sanitize_environment() == 0);
        CHECK(strcmp(getenv("PATH"), SYSTEM_PATH) == 0);
        CHECK(getenv("DYLD_INSERT_LIBRARIES") == NULL);
    }
    reset(TOOLCHAIN_PATH);
    CHECK(sanitize_environment() == 0);
    CHECK(install_workload_path() == 0);
    char directory[PATH_MAX];
    CHECK(resolve_bundled_executable("", directory) == 0);
    directory[strlen(directory) - 1] = '\0';
    char expected[PATH_MAX + sizeof(TOOLCHAIN_PATH)];
    CHECK(snprintf(expected, sizeof(expected), "%s:%s", directory, TOOLCHAIN_PATH) > 0);
    CHECK(strcmp(getenv("PATH"), expected) == 0);
    reset("/private/tmp:" SYSTEM_PATH);
    CHECK(install_workload_path() != 0);
    CHECK(errno == EPERM);
    puts("runner environment source tests passed");
    return 0;
}
