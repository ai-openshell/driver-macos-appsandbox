#!/usr/bin/env fish

# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

# Build native inputs in a fresh sibling directory, then assemble every helper
# before signing the outer runner. Compiled products are never executed here.
argparse h/help 'runtime-dir=' 'output-dir=' 'signing-identity=' -- $argv
or exit 2
if set -q _flag_help
    printf '%s\n' \
        'Usage: build-runner.fish --runtime-dir RUST_BIN_DIR --output-dir NEW_ABSOLUTE_PATH [--signing-identity ID]' \
        'Builds the complete installation candidate without executing any product.'
    exit 0
end
if not set -q _flag_runtime_dir; or not set -q _flag_output_dir; or test (count $argv) -ne 0
    printf '%s\n' 'Provide --runtime-dir and --output-dir.' >&2
    exit 2
end
if not string match -q '/*' -- "$_flag_output_dir"; or test -e "$_flag_output_dir"; or test -L "$_flag_output_dir"
    printf '%s\n' 'Output must be a new absolute directory.' >&2
    exit 2
end
set -l root (path resolve (status dirname))
set -l output (path resolve "$_flag_output_dir")
set -l inputs "$output.inputs"
if test -e "$inputs"; or test -L "$inputs"
    printf 'Build input directory already exists: %s\n' "$inputs" >&2
    exit 2
end
source "$root/scripts/artifact-guard.fish"
or exit 1
for name in appsandbox-helper appsandbox-supervisor openshell-driver-appsandbox
    appsandbox_require_executable "$_flag_runtime_dir/$name"
    or exit 1
end
set -l identity '-'
if set -q _flag_signing_identity
    set identity "$_flag_signing_identity"
end
/bin/mkdir "$inputs"
or exit 1
/bin/mkdir "$inputs/native"
or exit 1
/usr/bin/clang -O2 -Wall -Wextra -Werror "$root/src/runner.c" -o "$inputs/native/runner"
or exit 1
/usr/bin/clang -O2 -Wall -Wextra -Werror -DAPPSANDBOX_PREFLIGHT_CONTROL \
    "$root/src/runner.c" -o "$inputs/native/appsandbox-preflight-control"
or exit 1
fish "$root/scripts/build-assurance-probes.fish" --output-dir "$inputs/assurance" --signing-identity "$identity"
or exit 1
fish "$root/scripts/assemble-installation.fish" --runtime-dir "$_flag_runtime_dir" \
    --native-dir "$inputs/native" --assurance-dir "$inputs/assurance" \
    --output-dir "$output" --signing-identity "$identity"
exit $status
