#!/bin/bash

# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

# Run Cargo outside the parent workspace and use one target per checkout. This
# keeps Cargo configuration and path-dependency fingerprints checkout-specific.
set -euo pipefail

usage() {
    printf '%s\n' \
        'Usage: build-driver.sh --local-repo PATH [--target-dir PATH]' \
        '                       [--toolchain NAME] [--release] [--check-only | --test]' \
        '                       [--features LIST]' \
        'Requires an existing Cargo.lock and an installed Rust 1.95.0 toolchain.' \
        'Default toolchain: 1.95.0. No toolchain is installed or updated.'
}

usage_error() {
    printf '%s: %s\n' "${0##*/}" "$1" >&2
    exit 2
}

# Resolve symlinks in the longest existing prefix of a path that may not exist.
resolve_path() {
    local dir
    if [ -d "$1" ]; then
        (cd -P -- "$1" && pwd -P)
        return
    fi
    dir=$(resolve_path "$(dirname -- "$1")") || return 1
    printf '%s/%s\n' "${dir%/}" "$(basename -- "$1")"
}

help=0
release=0
check_only=0
run_tests=0
positional=()
while [ $# -gt 0 ]; do
    case $1 in
        -h | --help) help=1 ;;
        --local-repo) [ $# -ge 2 ] || usage_error "$1 needs a value"; local_repo=$2; shift ;;
        --local-repo=*) local_repo=${1#*=} ;;
        --target-dir) [ $# -ge 2 ] || usage_error "$1 needs a value"; target_dir=$2; shift ;;
        --target-dir=*) target_dir=${1#*=} ;;
        --toolchain) [ $# -ge 2 ] || usage_error "$1 needs a value"; toolchain=$2; shift ;;
        --toolchain=*) toolchain=${1#*=} ;;
        --features) [ $# -ge 2 ] || usage_error "$1 needs a value"; features=$2; shift ;;
        --features=*) features=${1#*=} ;;
        --release) release=1 ;;
        --check-only) check_only=1 ;;
        --test) run_tests=1 ;;
        --) shift; positional+=("$@"); break ;;
        -?*) usage_error "unknown option $1" ;;
        *) positional+=("$1") ;;
    esac
    shift
done
if [ "$help" -eq 1 ]; then
    usage
    exit 0
fi
if [ -z "${local_repo+set}" ] || [ "${#positional[@]}" -ne 0 ] || { [ "$check_only" -eq 1 ] && [ "$run_tests" -eq 1 ]; }; then
    usage >&2
    exit 2
fi
repo_root=$(cd -P -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
if [ ! -f "$repo_root/Cargo.lock" ]; then
    printf '%s\n' 'Cargo.lock is missing. Resolve and review the lockfile before using this build wrapper.' >&2
    exit 1
fi

rustup_bin=$(command -v rustup || true)
if [ -x "$HOME/.cargo/bin/rustup" ]; then
    rustup_bin="$HOME/.cargo/bin/rustup"
fi
if [ -z "$rustup_bin" ]; then
    printf '%s\n' 'rustup is required; install the selected compiler before building.' >&2
    exit 1
fi
selected_toolchain=${toolchain-1.95.0}
compiler_version=$("$rustup_bin" run "$selected_toolchain" rustc --version) || exit 1
if ! [[ $compiler_version =~ ^rustc\ 1\.95\.0\  ]]; then
    printf 'Expected Rust 1.95.0; selected compiler reports: %s\n' "$compiler_version" >&2
    exit 1
fi

checkout_key=$(printf '%s' "$repo_root" | shasum -a 256)
build_target="/private/tmp/openshell-driver-appsandbox-${checkout_key:0:12}-target"
if [ -n "${target_dir+set}" ]; then
    build_target=$(resolve_path "$target_dir")
fi
if [ -z "$build_target" ] || [ "$build_target" = / ] || [ "$build_target" = "$repo_root" ]; then
    printf '%s\n' 'Choose a dedicated build target directory.' >&2
    exit 1
fi
mkdir -p "$build_target" || exit 1
# The default sits in the shared /private/tmp under a name anyone can compute.
# Another local account that created it first would own every binary built
# there, so use it only when it is a real directory this account owns.
if [ -z "${target_dir+set}" ] && { [ -L "$build_target" ] || [ ! -O "$build_target" ]; }; then
    printf 'The default build target is not a directory you own: %s\nPass --target-dir with a directory of your own.\n' "$build_target" >&2
    exit 1
fi
disk_line=$(df -Pk "$build_target" | tail -n 1) || true
read -r -a disk_fields <<<"$disk_line"
if [ "${#disk_fields[@]}" -lt 4 ] || ! [[ ${disk_fields[3]} =~ ^[0-9]+$ ]]; then
    printf '%s\n' 'Cannot determine free disk space for the target directory.' >&2
    exit 1
fi
if [ "${disk_fields[3]}" -lt 1048576 ]; then
    printf '%s\n' 'Less than 1 GiB is free on the target filesystem. Free space before building.' >&2
    exit 1
fi

/bin/bash "$repo_root/scripts/prepare-upstream.sh" --local-repo "$local_repo" || exit 1
printf 'compiler=%s\n' "$compiler_version"
printf 'cargo=%s\n' "$("$rustup_bin" run "$selected_toolchain" cargo --version)"
printf 'target=%s\n' "$build_target"
printf 'free_kib=%s\n' "${disk_fields[3]}"
lock_sha256=$(shasum -a 256 "$repo_root/Cargo.lock") || true
printf 'lock_sha256=%s\n' "${lock_sha256%% *}"

cargo_action='build'
if [ "$check_only" -eq 1 ]; then
    cargo_action='check'
elif [ "$run_tests" -eq 1 ]; then
    cargo_action='test'
fi
cargo_args=("$cargo_action" --locked --manifest-path "$repo_root/Cargo.toml"
    --package openshell-driver-appsandbox)
if [ "$release" -eq 1 ]; then
    cargo_args+=(--release)
fi
if [ -n "${features+set}" ]; then
    cargo_args+=(--features "$features")
fi

# The upstream rust-toolchain.toml stays intact as source evidence. An explicit
# rustup selection controls this standalone build and does not trigger installs.
cd /private/tmp || exit 1
export CARGO_TARGET_DIR="$build_target"
export CARGO_INCREMENTAL=0
export CARGO_PROFILE_DEV_DEBUG=0
export CARGO_PROFILE_TEST_DEBUG=0
export CARGO_PROFILE_RELEASE_DEBUG=0
exec "$rustup_bin" run "$selected_toolchain" cargo "${cargo_args[@]}"
