# shellcheck shell=bash
# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

# Operator-side artifact checks for building and assembling a candidate. The
# root-run installer never sources this file; helper-admin.sh carries its own
# copies of these checks. Source checks never modify the input bundles.

appsandbox_require_executable() {
    local executable=$1
    if [ ! -f "$executable" ] || [ -L "$executable" ] || [ ! -x "$executable" ]; then
        printf 'Missing regular executable: %s\n' "$executable" >&2
        return 1
    fi
}

appsandbox_require_bundle() {
    local bundle=$1 unsafe_member name
    shift
    if [ ! -d "$bundle" ] || [ -L "$bundle" ]; then
        printf 'Missing regular bundle directory: %s\n' "$bundle" >&2
        return 1
    fi
    unsafe_member=$(/usr/bin/find "$bundle" ! -type d ! -type f -print -quit) || return 1
    if [ -n "$unsafe_member" ]; then
        printf 'Bundle contains a symlink or special file: %s\n' "$bundle" >&2
        return 1
    fi
    if [ ! -f "$bundle/Contents/Info.plist" ]; then
        printf 'Bundle has no regular Info.plist: %s\n' "$bundle" >&2
        return 1
    fi
    for name in "$@"; do
        appsandbox_require_executable "$bundle/Contents/MacOS/$name" || return 1
    done
}

appsandbox_require_installation_artifacts() {
    local artifacts=$1 name
    for name in appsandbox-helper appsandbox-supervisor appsandbox-preflight-control assurance-probe assurance-ls assurance-capabilities openshell-driver-appsandbox; do
        appsandbox_require_executable "$artifacts/$name" || return 1
    done
    appsandbox_require_bundle "$artifacts/AppSandboxRunner.app" runner helper realpath appsandbox-sftp AssuranceProbe AssuranceLS AssuranceCapabilities || return 1
    appsandbox_require_bundle "$artifacts/AssuranceHandler.app" AssuranceHandler
}

# This closed list is both the assembly format and the installation contract.
# Names are canonical relative paths: no leading ./, escapes, aliases or globs.
# It must equal appsandbox_artifact_files in helper-admin.sh.
appsandbox_artifact_files() {
    printf '%s\n' \
        AppSandboxRunner.app/Contents/Info.plist \
        AppSandboxRunner.app/Contents/MacOS/AssuranceCapabilities \
        AppSandboxRunner.app/Contents/MacOS/AssuranceLS \
        AppSandboxRunner.app/Contents/MacOS/AssuranceProbe \
        AppSandboxRunner.app/Contents/MacOS/appsandbox-sftp \
        AppSandboxRunner.app/Contents/MacOS/helper \
        AppSandboxRunner.app/Contents/MacOS/realpath \
        AppSandboxRunner.app/Contents/MacOS/runner \
        AppSandboxRunner.app/Contents/_CodeSignature/CodeResources \
        AssuranceHandler.app/Contents/Info.plist \
        AssuranceHandler.app/Contents/MacOS/AssuranceHandler \
        AssuranceHandler.app/Contents/_CodeSignature/CodeResources \
        appsandbox-helper \
        appsandbox-preflight-control \
        appsandbox-supervisor \
        assurance-capabilities \
        assurance-ls \
        assurance-probe \
        openshell-driver-appsandbox
}

appsandbox_verify_artifact_manifest() {
    local artifact_root=$1 expected_digest=$2
    local manifest="$artifact_root/artifacts-sha256.txt"
    local size line reconstructed raw_digest directory index path actual member known found
    local -a files=() lines=() allowed=() present=()
    if ! [[ $expected_digest =~ ^[0-9a-f]{64}$ ]]; then
        printf '%s\n' 'Expected artifact manifest digest must be lowercase SHA-256.' >&2
        return 1
    fi
    if [ ! -d "$artifact_root" ] || [ -L "$artifact_root" ] || [ ! -f "$manifest" ] || [ -L "$manifest" ]; then
        printf '%s\n' 'Artifact root or manifest has an invalid file type.' >&2
        return 1
    fi
    size=$(/usr/bin/stat -f '%z' "$manifest") || return 1
    if [ "$size" -gt 4096 ]; then
        printf '%s\n' 'Artifact manifest exceeds its fixed-format size limit.' >&2
        return 1
    fi
    while IFS= read -r line; do
        files+=("$line")
    done < <(appsandbox_artifact_files)
    while IFS= read -r line || [ -n "$line" ]; do
        lines+=("$line")
        if [ "${#lines[@]}" -gt "${#files[@]}" ]; then
            printf '%s\n' 'Artifact manifest has extra records.' >&2
            return 1
        fi
    done <"$manifest"
    if [ "${#lines[@]}" -ne "${#files[@]}" ]; then
        printf '%s\n' 'Artifact manifest is incomplete.' >&2
        return 1
    fi
    # Hash the parsed snapshot as canonical bytes. This binds every subsequent
    # record check to the supplied digest even if the source manifest changes.
    reconstructed=$(printf '%s\n' "${lines[@]}" | /usr/bin/shasum -a 256) || return 1
    if [ "${reconstructed:0:64}" != "$expected_digest" ]; then
        printf '%s\n' 'Artifact manifest does not match the reviewed digest.' >&2
        return 1
    fi
    raw_digest=$(/usr/bin/shasum -a 256 "$manifest") || return 1
    if [ "${raw_digest:0:64}" != "$expected_digest" ]; then
        printf '%s\n' 'Artifact manifest bytes are noncanonical or changed during reading.' >&2
        return 1
    fi
    appsandbox_require_installation_artifacts "$artifact_root" || return 1
    allowed=("$manifest")
    for directory in AppSandboxRunner.app AppSandboxRunner.app/Contents \
        AppSandboxRunner.app/Contents/MacOS AppSandboxRunner.app/Contents/_CodeSignature \
        AssuranceHandler.app AssuranceHandler.app/Contents \
        AssuranceHandler.app/Contents/MacOS AssuranceHandler.app/Contents/_CodeSignature; do
        if [ ! -d "$artifact_root/$directory" ] || [ -L "$artifact_root/$directory" ]; then
            printf 'Missing regular artifact directory: %s\n' "$directory" >&2
            return 1
        fi
        allowed+=("$artifact_root/$directory")
    done
    for ((index = 0; index < ${#files[@]}; index++)); do
        if ! [[ ${lines[index]} =~ ^[0-9a-f]{64}\ \ [A-Za-z0-9._/-]+$ ]] || [ "${lines[index]:66}" != "${files[index]}" ]; then
            printf '%s\n' 'Artifact manifest has an unexpected, duplicate or noncanonical path.' >&2
            return 1
        fi
        path="$artifact_root/${files[index]}"
        if [ ! -f "$path" ] || [ -L "$path" ]; then
            printf 'Artifact is not a regular file: %s\n' "${files[index]}" >&2
            return 1
        fi
        actual=$(/usr/bin/shasum -a 256 "$path") || return 1
        if [ "${actual:0:64}" != "${lines[index]:0:64}" ]; then
            printf 'Artifact differs from the reviewed manifest: %s\n' "${files[index]}" >&2
            return 1
        fi
        allowed+=("$path")
    done
    # NUL-delimited enumeration preserves unexpected newline-containing names.
    # Every directory and file must belong to the closed format above.
    while IFS= read -r -d '' member; do
        present+=("$member")
    done < <(/usr/bin/find "$artifact_root" -mindepth 1 -print0)
    if [ "${#present[@]}" -ne "${#allowed[@]}" ]; then
        printf '%s\n' 'Artifact tree has extra or missing members.' >&2
        return 1
    fi
    for member in "${present[@]}"; do
        found=0
        for known in "${allowed[@]}"; do
            if [ "$member" = "$known" ]; then
                found=1
                break
            fi
        done
        if [ "$found" -ne 1 ]; then
            printf '%s\n' 'Artifact tree contains an unlisted member.' >&2
            return 1
        fi
    done
}
