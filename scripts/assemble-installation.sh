#!/bin/bash

# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

# Assembly signs copied artifacts but never executes them. All input paths are
# explicit so the coordinator can bind a candidate to its recorded build inputs.
set -euo pipefail

# shellcheck source=scripts/artifact-guard.sh
source "$(dirname -- "${BASH_SOURCE[0]}")/artifact-guard.sh" || exit 1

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
        --native-dir) [ $# -ge 2 ] || usage_error "$1 needs a value"; native_dir=$2; shift ;;
        --native-dir=*) native_dir=${1#*=} ;;
        --assurance-dir) [ $# -ge 2 ] || usage_error "$1 needs a value"; assurance_dir=$2; shift ;;
        --assurance-dir=*) assurance_dir=${1#*=} ;;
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
        'Usage: assemble-installation.sh --runtime-dir PATH --native-dir PATH --assurance-dir PATH --output-dir NEW_ABSOLUTE_PATH [--signing-identity ID]' \
        'Inputs: Rust programs, raw runner/control, and signed assurance outputs. No program is executed.'
    exit 0
fi
if [ -z "${runtime_dir+set}" ] || [ -z "${native_dir+set}" ] || [ -z "${assurance_dir+set}" ] || [ -z "${output_dir+set}" ] || [ "${#positional[@]}" -ne 0 ]; then
    printf '%s\n' 'Provide all four input/output directories.' >&2
    exit 2
fi
if [[ $output_dir != /* ]] || [ -e "$output_dir" ] || [ -L "$output_dir" ]; then
    printf '%s\n' 'Output must be a new absolute directory.' >&2
    exit 2
fi
root=$(cd -P -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
runtime=$(resolve_path "$runtime_dir")
native=$(resolve_path "$native_dir")
assurance=$(resolve_path "$assurance_dir")
output=$(resolve_path "$output_dir")
identity=${signing_identity--}
for name in appsandbox-helper appsandbox-supervisor openshell-driver-appsandbox appsandbox-sftp; do
    appsandbox_require_executable "$runtime/$name" || exit 1
done
for name in runner realpath appsandbox-preflight-control; do
    appsandbox_require_executable "$native/$name" || exit 1
done
for name in assurance-probe assurance-ls assurance-capabilities AssuranceProbe AssuranceLS AssuranceCapabilities; do
    appsandbox_require_executable "$assurance/$name" || exit 1
    /usr/bin/codesign --verify --strict "$assurance/$name" || exit 1
done
appsandbox_require_bundle "$assurance/AssuranceHandler.app" AssuranceHandler || exit 1
/usr/bin/codesign --verify --deep --strict "$assurance/AssuranceHandler.app" || exit 1

# mkdir without -p reserves the fresh candidate root and fails if another
# assembler won the same destination after the checks above.
/bin/mkdir "$output" || exit 1
bundle="$output/AppSandboxRunner.app"
/bin/mkdir -p "$bundle/Contents/MacOS" || exit 1
for name in appsandbox-helper appsandbox-supervisor openshell-driver-appsandbox; do
    /bin/cp "$runtime/$name" "$output/$name" || exit 1
done
/bin/cp "$native/appsandbox-preflight-control" "$output/appsandbox-preflight-control" || exit 1
/bin/cp "$native/runner" "$bundle/Contents/MacOS/runner" || exit 1
/bin/cp "$native/runner" "$bundle/Contents/MacOS/helper" || exit 1
/bin/cp "$native/realpath" "$bundle/Contents/MacOS/realpath" || exit 1
/bin/cp "$runtime/appsandbox-sftp" "$bundle/Contents/MacOS/appsandbox-sftp" || exit 1
/bin/cp "$root/RunnerInfo.plist" "$bundle/Contents/Info.plist" || exit 1
for name in assurance-probe assurance-ls assurance-capabilities; do
    /bin/cp "$assurance/$name" "$output/$name" || exit 1
done
for name in AssuranceProbe AssuranceLS AssuranceCapabilities; do
    /bin/cp "$assurance/$name" "$bundle/Contents/MacOS/$name" || exit 1
done
/usr/bin/ditto --noacl --norsrc --noextattr "$assurance/AssuranceHandler.app" "$output/AssuranceHandler.app" || exit 1

/usr/bin/codesign --force --sign "$identity" --timestamp=none \
    --identifier com.nvidia.openshell.appsandbox.runner.helper \
    --entitlements "$root/helper-entitlements.plist" "$bundle/Contents/MacOS/helper" || exit 1
for name in AssuranceProbe AssuranceLS AssuranceCapabilities realpath appsandbox-sftp; do
    /usr/bin/codesign --force --sign "$identity" --timestamp=none --identifier "$name" \
        --entitlements "$root/helper-entitlements.plist" "$bundle/Contents/MacOS/$name" || exit 1
done
# The outer signature seals the complete bundle. No member changes afterward.
/usr/bin/codesign --force --sign "$identity" --timestamp=none \
    --entitlements "$root/strict-runner-entitlements.plist" "$bundle" || exit 1
/usr/bin/codesign --force --sign "$identity" --timestamp=none \
    --identifier com.nvidia.openshell.appsandbox.preflight-control "$output/appsandbox-preflight-control" || exit 1
for name in assurance-probe assurance-ls assurance-capabilities appsandbox-preflight-control; do
    /usr/bin/codesign --verify --strict "$output/$name" || exit 1
done
for name in AppSandboxRunner.app AssuranceHandler.app; do
    /usr/bin/codesign --verify --deep --strict "$output/$name" || exit 1
done
# Include bundle resources as well as executables so review and installation
# compare the same complete candidate. The output file does not hash itself.
pushd "$output" >/dev/null || exit 1
members=()
while IFS= read -r member; do
    members+=("$member")
done < <(appsandbox_artifact_files)
/usr/bin/shasum -a 256 "${members[@]}" >artifacts-sha256.txt || exit 1
manifest_digest=$(/usr/bin/shasum -a 256 artifacts-sha256.txt) || exit 1
manifest_digest=${manifest_digest:0:64}
popd >/dev/null || exit 1
appsandbox_verify_artifact_manifest "$output" "$manifest_digest" || exit 1
printf 'Complete installation candidate: %s\n' "$output"
printf 'Review and pin this manifest SHA-256 before installation: %s\n' "$manifest_digest"
