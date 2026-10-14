#!/bin/bash

# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

# Build artifacts only. Installation, outer-bundle signing, handler registration,
# execution, and qualification belong to the reviewed installer/collector.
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
        'Usage: build-assurance-probes.sh --output-dir ABSOLUTE_PATH [--signing-identity ID]' \
        'Default signing identity is ad hoc (-). No service or handler is started.'
    exit 0
fi
if [ -z "${output_dir+set}" ] || [ "${#positional[@]}" -ne 0 ] || [[ $output_dir != /* ]]; then
    printf '%s\n' 'An absolute --output-dir is required.' >&2
    exit 2
fi
root=$(cd -P -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
output=$(resolve_path "$output_dir")
if [ "$output" = / ] || [ "$output" = "$root" ] || [ -e "$output" ]; then
    printf '%s\n' 'Use a new output directory; existing artifacts are never overwritten.' >&2
    exit 2
fi
identity=${signing_identity--}
mkdir -p "$output/AssuranceHandler.app/Contents/MacOS" || exit 1

/usr/bin/clang -std=c11 -D_DARWIN_C_SOURCE -O2 -Wall -Wextra -Werror \
    -fstack-protector-strong "$root/src/assurance_probe.c" -lbsm -o "$output/assurance-probe" || exit 1
/usr/bin/clang -std=c11 -D_DARWIN_C_SOURCE -O2 -Wall -Wextra -Werror \
    -fstack-protector-strong "$root/src/assurance_capabilities.c" -lbsm -o "$output/assurance-capabilities" || exit 1
/usr/bin/clang -fobjc-arc -O2 -Wall -Wextra -Werror -fstack-protector-strong \
    "$root/src/assurance_ls.m" -framework AppKit -framework CoreServices -o "$output/assurance-ls" || exit 1
/usr/bin/clang -fobjc-arc -O2 -Wall -Wextra -Werror -fstack-protector-strong \
    "$root/src/assurance_handler.m" -framework AppKit -o "$output/AssuranceHandler.app/Contents/MacOS/AssuranceHandler" || exit 1
cp "$output/assurance-probe" "$output/AssuranceProbe" || exit 1
cp "$output/assurance-ls" "$output/AssuranceLS" || exit 1
cp "$output/assurance-capabilities" "$output/AssuranceCapabilities" || exit 1

printf '%s\n' \
    '<?xml version="1.0" encoding="UTF-8"?>' \
    '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">' \
    '<plist version="1.0"><dict>' \
    '<key>CFBundleIdentifier</key><string>com.nvidia.openshell.assurance-handler</string>' \
    '<key>CFBundleExecutable</key><string>AssuranceHandler</string>' \
    '<key>CFBundlePackageType</key><string>APPL</string>' \
    '<key>CFBundleVersion</key><string>1</string>' \
    '<key>LSUIElement</key><true/>' \
    '<key>CFBundleURLTypes</key><array><dict>' \
    '<key>CFBundleURLName</key><string>Owned OpenShell assurance nonce</string>' \
    '<key>CFBundleURLSchemes</key><array><string>openshell-assurance-v1-c8d67f7a</string></array>' \
    '</dict></array></dict></plist>' >"$output/AssuranceHandler.app/Contents/Info.plist" || exit 1
for executable in assurance-probe assurance-ls assurance-capabilities AssuranceHandler.app; do
    /usr/bin/codesign --force --sign "$identity" --timestamp=none "$output/$executable" || exit 1
done
for executable in AssuranceProbe AssuranceLS AssuranceCapabilities; do
    # An empty entitlement dictionary preserves the parent's actual sandbox
    # without requesting Apple's separately compiled inheritance profile.
    /usr/bin/codesign --force --sign "$identity" --timestamp=none \
        --identifier "$executable" --entitlements "$root/helper-entitlements.plist" "$output/$executable" || exit 1
done
for executable in assurance-probe assurance-ls assurance-capabilities AssuranceProbe AssuranceLS AssuranceCapabilities AssuranceHandler.app; do
    /usr/bin/codesign --verify --strict "$output/$executable" || exit 1
done
printf 'Assurance artifacts prepared at %s\n' "$output"
