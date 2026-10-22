// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

/* The stock CLI resolves downloads with GNU realpath -e -- PATH. Use libc
 * under the workload's inherited sandbox, requiring every target to exist.
 * This helper has no launch authority, credentials, or optional entitlements. */
#include <errno.h>
#include <limits.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

int main(int argc, char **argv) {
    bool quiet = false;
    int first = 1;
    for (; first < argc; ++first) {
        if (strcmp(argv[first], "--") == 0) { ++first; break; }
        if (argv[first][0] != '-') break;
        if (strcmp(argv[first], "-e") == 0 || strcmp(argv[first], "--canonicalize-existing") == 0) continue;
        if (strcmp(argv[first], "-q") == 0 || strcmp(argv[first], "--quiet") == 0) { quiet = true; continue; }
        fprintf(stderr, "realpath: unsupported option: %s\n", argv[first]);
        return 2;
    }
    if (first == argc) {
        fputs("usage: realpath [-e] [-q] [--] PATH...\n", stderr);
        return 2;
    }
    int status = 0;
    for (int index = first; index < argc; ++index) {
        char resolved[PATH_MAX];
        struct stat info;
        /* Some libc versions permit a missing final component. lstat also
         * rejects it after resolution; never weaken the CLI's symlink guard. */
        if (realpath(argv[index], resolved) == NULL || lstat(resolved, &info) != 0) {
            if (!quiet) fprintf(stderr, "realpath: %s: %s\n", argv[index], strerror(errno));
            status = 1;
            continue;
        }
        if (puts(resolved) == EOF) return 1;
    }
    return fflush(stdout) == 0 ? status : 1;
}
