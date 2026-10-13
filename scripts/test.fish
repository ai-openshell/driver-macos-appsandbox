#!/usr/bin/env fish

# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

# Run every check that needs no root, installed helper, service or network:
# Rust tests, C/ObjC source tests, fish installer tests and Python tests.
function usage
    printf '%s\n' \
        'Usage: test.fish --local-repo PATH [--target-dir PATH] [--toolchain NAME]' \
        'Prepares the pinned dependency through build-driver.fish, then runs all tests.'
end

set -l forwarded $argv
argparse h/help 'local-repo=' 'target-dir=' 'toolchain=' -- $argv
or exit 2
if set -q _flag_help
    usage
    exit 0
end
if not set -q _flag_local_repo; or test (count $argv) -ne 0
    usage >&2
    exit 2
end
set -l root (path resolve (status dirname)/..)

fish "$root/scripts/build-driver.fish" --test $forwarded
or exit 1

set -g appsandbox_test_build (/usr/bin/mktemp -d /private/tmp/appsandbox-tests.XXXXXX)
or exit 1
function remove_appsandbox_test_build --on-event fish_exit
    /bin/rm -rf -- "$appsandbox_test_build"
end
set -l build "$appsandbox_test_build"
set -l cflags -O2 -Wall -Wextra -Werror
/usr/bin/clang -std=c11 -D_DARWIN_C_SOURCE $cflags "$root/tests/assurance_capabilities_source.c" -lbsm \
    -o "$build/assurance_capabilities_source"
and "$build/assurance_capabilities_source"
or exit 1
/usr/bin/clang -fobjc-arc $cflags "$root/tests/assurance_handler_source.m" -framework AppKit \
    -o "$build/assurance_handler_source"
and "$build/assurance_handler_source"
or exit 1
/usr/bin/clang -std=c11 $cflags "$root/tests/native_debug_queue_test.c" -o "$build/native_debug_queue_test"
and "$build/native_debug_queue_test"
or exit 1
/usr/bin/clang -std=c11 $cflags "$root/tests/native_launch_proof_source.c" -o "$build/native_launch_proof_source"
and "$build/native_launch_proof_source" "$root/tests/fixtures/native-launch-proof-v1.bin.fixture"
or exit 1
printf '%s\n' 'C and Objective-C source tests passed.'

for name in test-install-admin test-install-artifacts test-install-bundle-modes test-install-deploy test-install-manifest test-install-parent-guard
    fish "$root/scripts/$name.fish"
    or exit 1
end
printf '%s\n' 'Fish installer tests passed.'

# The benchmark harness uses hashlib.file_digest, so the system Python 3.9 is too old.
uv --no-cache run --no-project --no-config --python '>=3.11' \
    python -m unittest discover -s "$root/tests" -p 'test_*.py'
