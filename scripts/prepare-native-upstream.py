#!/usr/bin/env python3
# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Derive the native dependency tree without editing the pinned source snapshot."""

import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import tempfile


BASE_DIGEST = "df540188a0967f12295983e9c0a525d95c77a9f1609259412daf58b3095b2f74"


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
                record = ["file", mode, hashlib.sha256(path.read_bytes()).hexdigest()]
            elif stat.S_ISDIR(info.st_mode):
                record = ["directory", mode]
            else:
                raise ValueError("unsupported source entry: " + relative)
            result[relative] = record
    return result


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def main():
    root = Path(__file__).resolve().parents[1]
    base = root / ".upstream/OpenShell"
    destination = root / ".upstream/OpenShell-native"
    if base.is_symlink() or digest(inventory(base)) != BASE_DIGEST:
        raise RuntimeError("pinned OpenShell snapshot changed; run prepare-upstream.sh")
    patches = sorted((root / "patches/OpenShell").glob("*.patch"))
    if not patches:
        raise RuntimeError("native upstream patch set is empty")
    os.umask(0o022)
    with tempfile.TemporaryDirectory(prefix=".native-prepare-", dir=base.parent) as temporary:
        stage = Path(temporary) / "OpenShell-native"
        shutil.copytree(base, stage, symlinks=True)
        # A parent Git worktree otherwise makes git apply silently skip paths
        # outside its cwd prefix, even with --no-index. Treat the stage as standalone.
        patch_environment = os.environ.copy()
        patch_environment["GIT_CEILING_DIRECTORIES"] = str(stage.parent)
        for patch in patches:
            # git apply fails atomically on mismatches and never uses fuzz.
            subprocess.run(["git", "apply", "--no-index", "--check", str(patch)], cwd=stage, env=patch_environment, check=True)
            subprocess.run(["git", "apply", "--no-index", str(patch)], cwd=stage, env=patch_environment, check=True)
        expected = inventory(stage)
        if destination.exists() or destination.is_symlink():
            if destination.is_symlink() or inventory(destination) != expected:
                raise RuntimeError("derived OpenShell-native differs; existing tree was left untouched")
        else:
            stage.rename(destination)
        print("native_snapshot_sha256=" + digest(expected))
        print("native_patchset_sha256=" + digest({p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in patches}))


if __name__ == "__main__":
    main()
