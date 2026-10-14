#!/bin/bash

# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

# Rebuild the dependency tree from a commit, then compare it before accepting an
# existing snapshot. A patch edit never silently blesses an already edited tree.
set -euo pipefail

usage() {
    printf '%s\n' \
        'Usage: prepare-upstream.sh --local-repo PATH [--verify-only]' \
        'Read the pinned commit from an existing local OpenShell Git repository.' \
        'No network access, fetch, reset, or edits to an existing snapshot occur.'
}

usage_error() {
    printf '%s: %s\n' "${0##*/}" "$1" >&2
    exit 2
}

help=0
verify_only=0
positional=()
while [ $# -gt 0 ]; do
    case $1 in
        -h | --help) help=1 ;;
        --local-repo) [ $# -ge 2 ] || usage_error "$1 needs a value"; local_repo=$2; shift ;;
        --local-repo=*) local_repo=${1#*=} ;;
        --verify-only) verify_only=1 ;;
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
if [ -z "${local_repo+set}" ] || [ "${#positional[@]}" -ne 0 ]; then
    usage >&2
    exit 2
fi

repo_root=$(cd -P -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
upstream_root="$repo_root/.upstream"
snapshot="$upstream_root/OpenShell"
# git archive records group-writable modes. Normalize extracted files to the
# same 0644/0755 modes regardless of the invoking shell's umask.
umask 022
for required in git tar shasum mktemp uv; do
    if ! command -v "$required" >/dev/null 2>&1; then
        printf 'Missing required program: %s\n' "$required" >&2
        exit 1
    fi
done
if [ ! -x /usr/bin/python3 ]; then
    printf '%s\n' 'This macOS bootstrap requires /usr/bin/python3 (Xcode command line tools).' >&2
    exit 1
fi

revision=$(cat "$repo_root/UPSTREAM_REVISION")
revision=${revision#"${revision%%[![:space:]]*}"}
revision=${revision%"${revision##*[![:space:]]}"}
if ! [[ $revision =~ ^[0-9a-f]{40}$ ]]; then
    printf '%s\n' 'UPSTREAM_REVISION must contain one full lowercase Git commit ID.' >&2
    exit 1
fi
source_commit=$(git --no-replace-objects -C "$local_repo" rev-parse --verify "$revision^{commit}") || exit 1
if [ "$source_commit" != "$revision" ]; then
    printf '%s\n' 'The source repository did not resolve the exact pinned commit.' >&2
    exit 1
fi
if [ "$verify_only" -eq 1 ] && [ ! -d "$snapshot" ]; then
    printf 'No prepared dependency exists at %s\n' "$snapshot" >&2
    exit 1
fi
if [ -L "$upstream_root" ] || { [ -e "$upstream_root" ] && [ ! -d "$upstream_root" ]; }; then
    printf '%s\n' 'The .upstream directory must be a real directory.' >&2
    exit 1
fi
if [ -L "$snapshot" ] || { [ -e "$snapshot" ] && [ ! -d "$snapshot" ]; }; then
    printf '%s\n' 'The dependency snapshot must be a real directory.' >&2
    exit 1
fi

mkdir -p "$upstream_root" || exit 1
upstream_stage=$(mktemp -d "$upstream_root/.prepare.XXXXXXXX") || exit 1
upstream_install_lock=
cleanup_upstream_stage() {
    if [ -d "$upstream_stage" ]; then
        command rm -rf -- "$upstream_stage" || true
    fi
    if [ -n "$upstream_install_lock" ]; then
        command rmdir -- "$upstream_install_lock" || true
    fi
}
trap cleanup_upstream_stage EXIT
expected="$upstream_stage/OpenShell"
mkdir "$expected" || exit 1

# These paths are the complete dependency source selection. Git archives the
# commit object, so unrelated source-checkout edits cannot enter the snapshot.
git --no-replace-objects -c tar.umask=0002 -C "$local_repo" archive --format=tar \
    --output="$upstream_stage/upstream.tar" "$revision" \
    Cargo.toml Cargo.lock rust-toolchain.toml LICENSE crates proto scripts || exit 1
tar -xf "$upstream_stage/upstream.tar" -C "$expected" || exit 1
printf 'source_commit=%s\n' "$revision"
printf 'source_tree=%s\n' "$(git --no-replace-objects -C "$local_repo" rev-parse "$revision^{tree}")"

# Include every directory, file mode and symlink target. A content-only diff
# misses executable-bit changes; following symlinks would miss target changes.
compare_program='
import hashlib
import json
import os
from pathlib import Path
import stat
import sys

def inventory(root):
    result = {}
    for directory, names, files in os.walk(root, followlinks=False):
        for name in sorted(names + files):
            path = Path(directory) / name
            info = path.lstat()
            mode = stat.S_IMODE(info.st_mode)
            relative = path.relative_to(root).as_posix()
            if stat.S_ISLNK(info.st_mode):
                record = ["symlink", mode, os.readlink(path)]
            elif stat.S_ISREG(info.st_mode):
                digest = hashlib.sha256()
                with path.open("rb") as source:
                    for block in iter(lambda: source.read(1024 * 1024), b""):
                        digest.update(block)
                record = ["file", mode, digest.hexdigest()]
            elif stat.S_ISDIR(info.st_mode):
                record = ["directory", mode]
            else:
                raise ValueError("Unsupported source entry: " + repr(relative))
            result[relative] = record
    return result

expected = inventory(Path(sys.argv[1]))
encoded = json.dumps(expected, sort_keys=True, separators=(",", ":")).encode()
print("snapshot_sha256=" + hashlib.sha256(encoded).hexdigest())
print("snapshot_entries=" + str(len(expected)))
if len(sys.argv) == 3:
    actual = inventory(Path(sys.argv[2]))
    changed = sorted(name for name in expected.keys() | actual.keys()
                     if expected.get(name) != actual.get(name))
    if changed:
        print("Dependency snapshot differs; existing files were left untouched.", file=sys.stderr)
        for name in changed[:20]:
            print("  " + repr(name), file=sys.stderr)
        if len(changed) > 20:
            print("  Additional changed entries: " + str(len(changed) - 20), file=sys.stderr)
        sys.exit(1)
'
# Updating the pin also requires reviewing this digest. It pins the extracted
# files and modes, not tar header bytes, which vary between Git versions, and
# still detects local Git attribute or filter rules that alter file contents.
expected_source_sha256=34aedf51199ed91c173c72e084728929800c53e710dabdb2ef3f76fdecc16086
source_inventory=$(uv --no-cache run --no-project --no-config --no-python-downloads --offline \
    --python /usr/bin/python3 python -c "$compare_program" "$expected") || exit 1
source_sha256=$(printf '%s\n' "$source_inventory" | sed -n 's/^snapshot_sha256=//p')
if [ "$source_sha256" != "$expected_source_sha256" ]; then
    printf 'Pinned source snapshot checksum differs: %s\n' "$source_sha256" >&2
    exit 1
fi
printf 'source_snapshot_sha256=%s\n' "$source_sha256"

# Patch order is part of the build contract. Do not replace this explicit list
# with a glob: a newly added patch requires a deliberate ordering decision.
patches=(
    supervisor-native-composition.patch
    supervisor-offline-network.patch
)
for available_patch in "$repo_root"/patches/*.patch; do
    [ -e "$available_patch" ] || continue
    patch_name=$(basename -- "$available_patch")
    declared=0
    for known_patch in "${patches[@]}"; do
        if [ "$known_patch" = "$patch_name" ]; then
            declared=1
        fi
    done
    if [ "$declared" -ne 1 ]; then
        printf 'Patch has no declared application order: %s\n' "$patch_name" >&2
        exit 1
    fi
done
for patch_name in "${patches[@]}"; do
    patch_file="$repo_root/patches/$patch_name"
    if [ ! -f "$patch_file" ]; then
        printf 'Missing maintained patch: %s\n' "$patch_name" >&2
        exit 1
    fi
    # Stop repository discovery at the staging directory. git apply must act
    # on this source tree without consulting the enclosing workspace index.
    env GIT_CEILING_DIRECTORIES="$upstream_stage" \
        git -C "$expected" apply --check --whitespace=error-all "$patch_file" || exit 1
    env GIT_CEILING_DIRECTORIES="$upstream_stage" \
        git -C "$expected" apply --whitespace=error-all "$patch_file" || exit 1
    patch_sha256=$(shasum -a 256 "$patch_file") || true
    printf 'patch=%s sha256=%s\n' "$patch_name" "${patch_sha256%% *}"
done

compare_paths=("$expected")
if [ -d "$snapshot" ]; then
    compare_paths+=("$snapshot")
fi
uv --no-cache run --no-project --no-config --no-python-downloads --offline \
    --python /usr/bin/python3 python -c "$compare_program" "${compare_paths[@]}" || exit 1

if [ "${#compare_paths[@]}" -eq 2 ]; then
    if [ ! -d "$snapshot" ] || [ -L "$snapshot" ]; then
        printf '%s\n' 'The dependency snapshot changed during verification; retry.' >&2
        exit 1
    fi
    printf 'Verified existing dependency: %s\n' "$snapshot"
else
    # Serialize the first installation. Without this lock, mv could nest one
    # prepared tree inside another if a concurrent writer creates the target.
    install_lock="$upstream_root/.install-lock"
    if ! mkdir "$install_lock"; then
        printf '%s\n' 'Another preparation is installing the dependency; retry verification.' >&2
        exit 1
    fi
    upstream_install_lock="$install_lock"
    if [ -e "$snapshot" ] || [ -L "$snapshot" ]; then
        printf '%s\n' 'A dependency snapshot appeared during preparation; retry verification.' >&2
        exit 1
    fi
    mv "$expected" "$snapshot" || exit 1
    printf 'Prepared dependency: %s\n' "$snapshot"
fi
