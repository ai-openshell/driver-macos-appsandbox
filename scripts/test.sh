#!/bin/bash

# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

# Run every check that needs no root, installed helper, service or network:
# Rust tests, C/ObjC source tests, installer tests and Python tests.
set -euo pipefail

usage() {
    printf '%s\n' \
        'Usage: test.sh --local-repo PATH [--target-dir PATH] [--toolchain NAME]' \
        'Prepares the pinned dependency through build-driver.sh, then runs all tests.'
}

forwarded=("$@")
local_repo=
while [ $# -gt 0 ]; do
    case $1 in
        -h | --help)
            usage
            exit 0
            ;;
        --local-repo | --target-dir | --toolchain)
            if [ $# -lt 2 ]; then
                printf 'test.sh: %s: option requires an argument\n' "$1" >&2
                exit 2
            fi
            if [ "$1" = --local-repo ]; then
                local_repo=$2
            fi
            shift 2
            ;;
        --local-repo=*)
            local_repo=${1#*=}
            shift
            ;;
        --target-dir=* | --toolchain=*)
            shift
            ;;
        *)
            usage >&2
            exit 2
            ;;
    esac
done
if [ -z "$local_repo" ]; then
    usage >&2
    exit 2
fi
root=$(cd -P -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)

/bin/bash "$root/scripts/build-driver.sh" --test "${forwarded[@]}" || exit 1

appsandbox_test_build=$(/usr/bin/mktemp -d /private/tmp/appsandbox-tests.XXXXXX) || exit 1
trap '/bin/rm -rf -- "$appsandbox_test_build"' EXIT
build=$appsandbox_test_build
cflags=(-O2 -Wall -Wextra -Werror)
{ /usr/bin/clang -std=c11 -D_DARWIN_C_SOURCE "${cflags[@]}" "$root/tests/native_socket_source.c" \
    -o "$build/native_socket_source" && "$build/native_socket_source"; } || exit 1
{ /usr/bin/clang -std=c11 -D_DARWIN_C_SOURCE "${cflags[@]}" "$root/tests/assurance_capabilities_source.c" -lbsm \
    -o "$build/assurance_capabilities_source" &&
    "$build/assurance_capabilities_source"; } || exit 1
{ /usr/bin/clang -fobjc-arc "${cflags[@]}" "$root/tests/assurance_handler_source.m" -framework AppKit \
    -o "$build/assurance_handler_source" &&
    "$build/assurance_handler_source"; } || exit 1
{ /usr/bin/clang -std=c11 "${cflags[@]}" "$root/tests/native_launch_proof_source.c" -o "$build/native_launch_proof_source" &&
    "$build/native_launch_proof_source" "$root/tests/fixtures/native-launch-proof-v2.bin.fixture"; } || exit 1
{ /usr/bin/clang -std=c11 "${cflags[@]}" "$root/tests/runner_environment_source.c" -o "$build/runner_environment_source" &&
    "$build/runner_environment_source"; } || exit 1
# Same flags as build-runner.sh, so the tested runner source compiles as shipped.
{ /usr/bin/clang "${cflags[@]}" "$root/tests/runner_terminal_source.c" -o "$build/runner_terminal_source" &&
    "$build/runner_terminal_source"; } || exit 1
printf '%s\n' 'C and Objective-C source tests passed.'

for name in test-install-admin test-install-artifacts test-install-bundle-modes test-install-deploy test-install-manifest test-install-parent-guard test-install-script; do
    /bin/bash "$root/scripts/$name.sh" || exit 1
done
printf '%s\n' 'Installer tests passed.'

# The benchmark harness uses hashlib.file_digest, so the system Python 3.9 is too old.
uv --no-cache run --no-project --no-config --python '>=3.11' \
    python -m unittest discover -s "$root/tests" -p 'test_*.py'
