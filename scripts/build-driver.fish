#!/usr/bin/env fish

# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

# Run Cargo outside the parent workspace and use one target per checkout. This
# keeps Cargo configuration and path-dependency fingerprints checkout-specific.
function usage
    printf '%s\n' \
        'Usage: build-driver.fish --local-repo PATH [--target-dir PATH]' \
        '                         [--toolchain NAME] [--release] [--check-only | --test]' \
        '                         [--features LIST]' \
        'Requires an existing Cargo.lock and an installed Rust 1.95.0 toolchain.' \
        'Default toolchain: 1.95.0. No toolchain is installed or updated.'
end

argparse h/help 'local-repo=' 'target-dir=' 'toolchain=' 'features=' release check-only test -- $argv
or exit 2
if set -q _flag_help
    usage
    exit 0
end
if not set -q _flag_local_repo; or test (count $argv) -ne 0; or begin
        set -q _flag_check_only; and set -q _flag_test
    end
    usage >&2
    exit 2
end
set -l repo_root (path resolve (status dirname)/..)
if not test -f "$repo_root/Cargo.lock"
    printf '%s\n' 'Cargo.lock is missing. Resolve and review the lockfile before using this build wrapper.' >&2
    exit 1
end

set -l rustup_bin (command -s rustup)
if test -x "$HOME/.cargo/bin/rustup"
    set rustup_bin "$HOME/.cargo/bin/rustup"
end
if test -z "$rustup_bin"
    printf '%s\n' 'rustup is required; install the selected compiler before building.' >&2
    exit 1
end
set -l selected_toolchain 1.95.0
if set -q _flag_toolchain
    set selected_toolchain "$_flag_toolchain"
end
set -l compiler_version ($rustup_bin run "$selected_toolchain" rustc --version)
or exit 1
if not string match -rq '^rustc 1\.95\.0 ' -- "$compiler_version"
    printf 'Expected Rust 1.95.0; selected compiler reports: %s\n' "$compiler_version" >&2
    exit 1
end

set -l checkout_key (printf '%s' "$repo_root" | shasum -a 256 | string sub -l 12)
set -l build_target "/private/tmp/openshell-driver-appsandbox-$checkout_key-target"
if set -q _flag_target_dir
    set build_target (path resolve "$_flag_target_dir")
end
if test -z "$build_target"; or test "$build_target" = /; or test "$build_target" = "$repo_root"
    printf '%s\n' 'Choose a dedicated build target directory.' >&2
    exit 1
end
mkdir -p "$build_target"
or exit 1
set -l disk_fields (df -Pk "$build_target" | tail -n 1 | string split -n ' ')
if test (count $disk_fields) -lt 4; or not string match -rq '^[0-9]+$' -- "$disk_fields[4]"
    printf '%s\n' 'Cannot determine free disk space for the target directory.' >&2
    exit 1
end
if test "$disk_fields[4]" -lt 1048576
    printf '%s\n' 'Less than 1 GiB is free on the target filesystem. Free space before building.' >&2
    exit 1
end

fish "$repo_root/scripts/prepare-upstream.fish" --local-repo "$_flag_local_repo"
or exit 1
printf 'compiler=%s\n' "$compiler_version"
printf 'cargo=%s\n' ($rustup_bin run "$selected_toolchain" cargo --version)
printf 'target=%s\n' "$build_target"
printf 'free_kib=%s\n' "$disk_fields[4]"
printf 'lock_sha256=%s\n' (shasum -a 256 "$repo_root/Cargo.lock" | string split -f 1 ' ')

set -l cargo_action build
if set -q _flag_check_only
    set cargo_action check
else if set -q _flag_test
    set cargo_action test
end
set -l cargo_args "$cargo_action" --locked --manifest-path "$repo_root/Cargo.toml" \
    --package openshell-driver-appsandbox
if set -q _flag_release
    set -a cargo_args --release
end
if set -q _flag_features
    set -a cargo_args --features "$_flag_features"
end

# The upstream rust-toolchain.toml stays intact as source evidence. An explicit
# rustup selection controls this standalone build and does not trigger installs.
cd /private/tmp
or exit 1
set -lx CARGO_TARGET_DIR "$build_target"
set -lx CARGO_INCREMENTAL 0
set -lx CARGO_PROFILE_DEV_DEBUG 0
set -lx CARGO_PROFILE_TEST_DEBUG 0
set -lx CARGO_PROFILE_RELEASE_DEBUG 0
$rustup_bin run "$selected_toolchain" cargo $cargo_args
exit $status
