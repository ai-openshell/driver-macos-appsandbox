#!/usr/bin/env python3
# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Check complete-package failures with inert files, without builds or products."""

import importlib.util
from pathlib import Path
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    "package_release", ROOT / "scripts/package-release.py"
)
package = importlib.util.module_from_spec(spec)
spec.loader.exec_module(package)


def rejected(call):
    try:
        call()
    except (ValueError, subprocess.CalledProcessError):
        return
    raise AssertionError("Incomplete or changed release was accepted")


with tempfile.TemporaryDirectory(prefix="appsandbox-release-contract-") as temporary:
    root = Path(temporary)
    members = package.run(
        "/bin/bash",
        "-c",
        'source "$1"; appsandbox_artifact_files',
        "fixture",
        ROOT / "scripts/artifact-guard.sh",
    ).splitlines()
    for name in members:
        path = root / "installation" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("inert installation fixture\n")
        path.chmod(0o755)
    (root / "installation/artifacts-sha256.txt").write_text(
        "".join(
            f"{package.sha256(root / 'installation' / name)}  {name}\n"
            for name in members
        )
    )
    required = [
        *(f"bin/{name}" for name in package.TOOLS),
        "scripts/setup-operator.sh",
        "scripts/helper-admin.sh",
        "scripts/e2e-lifecycle.sh",
        "scripts/e2e-parity.py",
        "scripts/accept-installed-release.py",
        "scripts/e2e-codex.py",
        "scripts/e2e-recovery.py",
        "scripts/e2e-host-resources.py",
        *(f"deploy/{name}" for name in package.DEPLOY),
        "LICENSE",
        "licenses/OpenShell-LICENSE",
        "licenses/Z3-LICENSE.txt",
        "README.md",
        "AGENTS.md",
        "CONTRIBUTING.md",
        "SECURITY.md",
        ".agents/skills/openshell-appsandbox/SKILL.md",
        "docs/install.md",
        "source-manifest.json",
        "lib/libz3.fixture.dylib",
    ]
    for name in required:
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("inert release fixture\n")
        path.chmod(0o755)
    package.check_layout(root)
    gateway = root / "bin/openshell-gateway"
    gateway.unlink()
    rejected(lambda: package.check_layout(root))
    gateway.write_text("inert release fixture\n")
    gateway.chmod(0o755)
    nested = root / "docs" / package.CHECKSUMS
    nested.write_text("also covered by the outer manifest\n")
    package.write_checksums(root)
    package.verify_checksums(root)
    nested.write_text("changed nested file\n")
    rejected(lambda: package.verify_checksums(root))
    package.write_checksums(root)
    extra = root / "installation/unlisted-tool"
    extra.write_text("must not widen the root installation\n")
    rejected(lambda: package.check_layout(root))
    extra.unlink()
    alias = root / "lib/alias"
    alias.symlink_to("/usr/bin/true")
    rejected(lambda: package.write_checksums(root))

with tempfile.TemporaryDirectory(prefix="appsandbox-z3-abi-") as temporary:
    for major, minor in [(4, 15), (5, 3)]:
        root = Path(temporary) / f"{major}-{minor}"
        (root / "lib").mkdir(parents=True)
        library = root / "lib/libz3.fixture.dylib"
        subprocess.run(
            ["/usr/bin/clang", "-mmacosx-version-min=11.0", "-dynamiclib", "-x", "c", "-", "-o", str(library)],
            input=(
                "void Z3_get_version(unsigned *a, unsigned *b, unsigned *c, unsigned *d) {"
                f"*a={major}; *b={minor}; *c=2; *d=0;"
                "}"
            ),
            text=True,
            check=True,
        )
        assert package.minimum_macos(library) == "11.0"
        if major == 4:
            rejected(lambda: package.z3_version(root))
        else:
            assert package.z3_version(root) == "5.3.2.0"

print(
    "Complete pair, checksum inventory and strict installation boundary verified with inert files."
)
