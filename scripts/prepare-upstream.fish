#!/usr/bin/env fish

# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

# Rebuild the dependency tree from a commit, then compare it before accepting an
# existing snapshot. A patch edit never silently blesses an already edited tree.
function usage
    printf '%s\n' \
        'Usage: prepare-upstream.fish --local-repo PATH [--verify-only]' \
        'Read the pinned commit from an existing local OpenShell Git repository.' \
        'No network access, fetch, reset, or edits to an existing snapshot occur.'
end

argparse h/help 'local-repo=' verify-only -- $argv
or exit 2
if set -q _flag_help
    usage
    exit 0
end
if not set -q _flag_local_repo; or test (count $argv) -ne 0
    usage >&2
    exit 2
end

set -l repo_root (path resolve (status dirname)/..)
set -l upstream_root "$repo_root/.upstream"
set -l snapshot "$upstream_root/OpenShell"
# git archive records group-writable modes. Normalize extracted files to the
# same 0644/0755 modes regardless of the invoking shell's umask.
umask 022
for required in git tar shasum mktemp uv
    if not command -q $required
        printf 'Missing required program: %s\n' "$required" >&2
        exit 1
    end
end
if not test -x /usr/bin/python3
    printf '%s\n' 'This macOS bootstrap requires /usr/bin/python3 (Xcode command line tools).' >&2
    exit 1
end

set -l revision (string trim -- (cat "$repo_root/UPSTREAM_REVISION"))
if not string match -rq '^[0-9a-f]{40}$' -- "$revision"
    printf '%s\n' 'UPSTREAM_REVISION must contain one full lowercase Git commit ID.' >&2
    exit 1
end
set -l source_commit (git --no-replace-objects -C "$_flag_local_repo" rev-parse --verify "$revision^{commit}")
or exit 1
if test "$source_commit" != "$revision"
    printf '%s\n' 'The source repository did not resolve the exact pinned commit.' >&2
    exit 1
end
if set -q _flag_verify_only; and not test -d "$snapshot"
    printf 'No prepared dependency exists at %s\n' "$snapshot" >&2
    exit 1
end
if test -L "$upstream_root"; or begin
        test -e "$upstream_root"; and not test -d "$upstream_root"
    end
    printf '%s\n' 'The .upstream directory must be a real directory.' >&2
    exit 1
end
if test -L "$snapshot"; or begin
        test -e "$snapshot"; and not test -d "$snapshot"
    end
    printf '%s\n' 'The dependency snapshot must be a real directory.' >&2
    exit 1
end

mkdir -p "$upstream_root"
or exit 1
set -g __appsandbox_upstream_stage (mktemp -d "$upstream_root/.prepare.XXXXXXXX")
or exit 1
set -g __appsandbox_upstream_install_lock ""
function cleanup_upstream_stage --on-event fish_exit
    if set -q __appsandbox_upstream_stage; and test -d "$__appsandbox_upstream_stage"
        command rm -rf -- "$__appsandbox_upstream_stage"
    end
    if test -n "$__appsandbox_upstream_install_lock"
        command rmdir -- "$__appsandbox_upstream_install_lock"
    end
end
set -l expected "$__appsandbox_upstream_stage/OpenShell"
mkdir "$expected"
or exit 1

# These paths are the complete dependency source selection. Git archives the
# commit object, so unrelated source-checkout edits cannot enter the snapshot.
git --no-replace-objects -c tar.umask=0002 -C "$_flag_local_repo" archive --format=tar \
    --output="$__appsandbox_upstream_stage/upstream.tar" "$revision" \
    Cargo.toml Cargo.lock rust-toolchain.toml LICENSE crates proto scripts
or exit 1
tar -xf "$__appsandbox_upstream_stage/upstream.tar" -C "$expected"
or exit 1
printf 'source_commit=%s\n' "$revision"
printf 'source_tree=%s\n' (git --no-replace-objects -C "$_flag_local_repo" rev-parse "$revision^{tree}")

# Include every directory, file mode and symlink target. A content-only diff
# misses executable-bit changes; following symlinks would miss target changes.
set -l compare_program '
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
set -l expected_source_sha256 34aedf51199ed91c173c72e084728929800c53e710dabdb2ef3f76fdecc16086
set -l source_inventory (uv --no-cache run --no-project --no-config --no-python-downloads --offline \
    --python /usr/bin/python3 python -c "$compare_program" "$expected")
or exit 1
set -l source_sha256 (string replace -rf '^snapshot_sha256=' '' -- $source_inventory)
if test "$source_sha256" != "$expected_source_sha256"
    printf 'Pinned source snapshot checksum differs: %s\n' "$source_sha256" >&2
    exit 1
end
printf 'source_snapshot_sha256=%s\n' "$source_sha256"

# Patch order is part of the build contract. Do not replace this explicit list
# with a glob: a newly added patch requires a deliberate ordering decision.
set -l patches \
    supervisor-native-composition.patch \
    supervisor-offline-network.patch
for available_patch in "$repo_root"/patches/*.patch
    set -l patch_name (path basename "$available_patch")
    if not contains -- "$patch_name" $patches
        printf 'Patch has no declared application order: %s\n' "$patch_name" >&2
        exit 1
    end
end
for patch_name in $patches
    set -l patch_file "$repo_root/patches/$patch_name"
    if not test -f "$patch_file"
        printf 'Missing maintained patch: %s\n' "$patch_name" >&2
        exit 1
    end
    # Stop repository discovery at the staging directory. git apply must act
    # on this source tree without consulting the enclosing workspace index.
    env GIT_CEILING_DIRECTORIES="$__appsandbox_upstream_stage" \
        git -C "$expected" apply --check --whitespace=error-all "$patch_file"
    or exit 1
    env GIT_CEILING_DIRECTORIES="$__appsandbox_upstream_stage" \
        git -C "$expected" apply --whitespace=error-all "$patch_file"
    or exit 1
    printf 'patch=%s sha256=%s\n' "$patch_name" (shasum -a 256 "$patch_file" | string split -f 1 ' ')
end

set -l compare_paths "$expected"
if test -d "$snapshot"
    set -a compare_paths "$snapshot"
end
uv --no-cache run --no-project --no-config --no-python-downloads --offline \
    --python /usr/bin/python3 python -c "$compare_program" $compare_paths
or exit 1

if test (count $compare_paths) -eq 2
    if not test -d "$snapshot"; or test -L "$snapshot"
        printf '%s\n' 'The dependency snapshot changed during verification; retry.' >&2
        exit 1
    end
    printf 'Verified existing dependency: %s\n' "$snapshot"
else
    # Serialize the first installation. Without this lock, mv could nest one
    # prepared tree inside another if a concurrent writer creates the target.
    set -l install_lock "$upstream_root/.install-lock"
    if not mkdir "$install_lock"
        printf '%s\n' 'Another preparation is installing the dependency; retry verification.' >&2
        exit 1
    end
    set -g __appsandbox_upstream_install_lock "$install_lock"
    if test -e "$snapshot"; or test -L "$snapshot"
        printf '%s\n' 'A dependency snapshot appeared during preparation; retry verification.' >&2
        exit 1
    end
    mv "$expected" "$snapshot"
    or exit 1
    printf 'Prepared dependency: %s\n' "$snapshot"
end
