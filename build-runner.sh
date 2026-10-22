#!/bin/bash

# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

# Build native inputs in a fresh sibling directory, then assemble every helper
# before signing the outer runner. Compiled products are never executed here.
set -euo pipefail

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
positional=()
while [ $# -gt 0 ]; do
    case $1 in
        -h | --help) help=1 ;;
        --runtime-dir) [ $# -ge 2 ] || usage_error "$1 needs a value"; runtime_dir=$2; shift ;;
        --runtime-dir=*) runtime_dir=${1#*=} ;;
        --output-dir) [ $# -ge 2 ] || usage_error "$1 needs a value"; output_dir=$2; shift ;;
        --output-dir=*) output_dir=${1#*=} ;;
        --signing-identity) [ $# -ge 2 ] || usage_error "$1 needs a value"; signing_identity=$2; shift ;;
        --signing-identity=*) signing_identity=${1#*=} ;;
        --) shift; positional+=("$@"); break ;;
        -?*) usage_error "unknown option $1" ;;
        *) positional+=("$1") ;;
    esac
    shift
done
if [ "$help" -eq 1 ]; then
    printf '%s\n' \
        'Usage: build-runner.sh --runtime-dir RUST_BIN_DIR --output-dir NEW_ABSOLUTE_PATH [--signing-identity ID]' \
        'Builds the complete installation candidate without executing any product.'
    exit 0
fi
if [ -z "${runtime_dir+set}" ] || [ -z "${output_dir+set}" ] || [ "${#positional[@]}" -ne 0 ]; then
    printf '%s\n' 'Provide --runtime-dir and --output-dir.' >&2
    exit 2
fi
if [[ $output_dir != /* ]] || [ -e "$output_dir" ] || [ -L "$output_dir" ]; then
    printf '%s\n' 'Output must be a new absolute directory.' >&2
    exit 2
fi
root=$(cd -P -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
output=$(resolve_path "$output_dir")
inputs="$output.inputs"
if [ -e "$inputs" ] || [ -L "$inputs" ]; then
    printf 'Build input directory already exists: %s\n' "$inputs" >&2
    exit 2
fi
# shellcheck source=scripts/artifact-guard.sh
source "$root/scripts/artifact-guard.sh" || exit 1
for name in appsandbox-helper appsandbox-supervisor openshell-driver-appsandbox appsandbox-sftp; do
    appsandbox_require_executable "$runtime_dir/$name" || exit 1
done
identity=${signing_identity--}
/bin/mkdir "$inputs" || exit 1
/bin/mkdir "$inputs/native" || exit 1
/usr/bin/clang -O2 -Wall -Wextra -Werror "$root/src/runner.c" -o "$inputs/native/runner" || exit 1
/usr/bin/clang -O2 -Wall -Wextra -Werror "$root/src/realpath.c" -o "$inputs/native/realpath" || exit 1
/usr/bin/clang -O2 -Wall -Wextra -Werror -DAPPSANDBOX_PREFLIGHT_CONTROL \
    "$root/src/runner.c" -o "$inputs/native/appsandbox-preflight-control" || exit 1
/bin/bash "$root/scripts/build-assurance-probes.sh" --output-dir "$inputs/assurance" --signing-identity "$identity" || exit 1
exec /bin/bash "$root/scripts/assemble-installation.sh" --runtime-dir "$runtime_dir" \
    --native-dir "$inputs/native" --assurance-dir "$inputs/assurance" \
    --output-dir "$output" --signing-identity "$identity"
