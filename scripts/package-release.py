#!/usr/bin/env python3
# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Package and verify matched tools around the unchanged privileged installation."""

import argparse
import ctypes
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import platform
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parents[1]
CHECKSUMS = "release-files-sha256.txt"
TOOLS = ("openshell", "openshell-gateway")
DEPLOY = (
    "gateway.toml.example",
    "com.nvidia.openshell.appsandbox.driver.plist",
    "com.nvidia.openshell.appsandbox.gateway.plist",
    "native-policy.yaml",
    "native-network-policy.yaml",
)
# Keep release documentation explicit. Local planning files and new source
# directories must never enter a distribution through a recursive copy.
PUBLIC_DOCS = (
    "account-capacity.md",
    "ci-runners.md",
    "development.md",
    "install.md",
    "operations.md",
    "parity.md",
    "release-readiness.md",
    "request-profile.md",
    "roadmap.md",
    "security-model.md",
    "workloads.md",
)
EXAMPLES = (
    "pi/README.md", "pi/policy.yaml", "pi/provider.yaml", "pi/models.json",
    "pi/settings.json", "pi/calc.py", "pi/test_calc.py",
    "native/README.md", "native/hello.c",
    "mcp/README.md", "mcp/policy.yaml", "mcp/server.py", "mcp/client.sh",
)


def run(*args, **kwargs):
    return subprocess.check_output(
        [str(arg) for arg in args], text=True, **kwargs
    ).strip()


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def files(root):
    result = []
    for path in sorted(root.rglob("*")):
        mode = path.lstat().st_mode
        if stat.S_ISREG(mode):
            result.append(path)
        elif not stat.S_ISDIR(mode):
            raise ValueError(f"Release contains a symlink or special file: {path}")
    return result


def check_public_docs(directory):
    if directory.is_symlink() or not directory.is_dir():
        raise ValueError("Release documentation must be a regular directory")
    expected = set(PUBLIC_DOCS)
    actual = set()
    for path in directory.rglob("*"):
        relative = path.relative_to(directory).as_posix()
        if path.is_symlink() or not path.is_file() or relative not in expected:
            raise ValueError(f"Unlisted release documentation member: {relative}")
        actual.add(relative)
    if actual != expected:
        raise ValueError("Release documentation is incomplete")


def copy_public_docs(source, destination):
    if source.is_symlink() or not source.is_dir():
        raise ValueError("Documentation source must be a regular directory")
    destination.mkdir()
    for name in PUBLIC_DOCS:
        path = source / name
        if path.is_symlink() or not path.is_file():
            raise ValueError(f"Missing public documentation: {name}")
        shutil.copy2(path, destination / name)
    check_public_docs(destination)


def check_layout(root):
    required = [
        *(f"bin/{name}" for name in TOOLS),
        "scripts/install.sh",
        "scripts/setup-operator.sh",
        "scripts/operator-status.py",
        "scripts/helper-admin.sh",
        "scripts/e2e-lifecycle.sh",
        "scripts/e2e-parity.py",
        "scripts/accept-installed-release.py",
        "scripts/e2e-codex.py",
        "scripts/e2e-recovery.py",
        "scripts/e2e-host-resources.py",
        *(f"examples/{name}" for name in EXAMPLES),
        *(f"deploy/{name}" for name in DEPLOY),
        "LICENSE",
        "licenses/OpenShell-LICENSE",
        "licenses/Z3-LICENSE.txt",
        "README.md",
        "CHANGELOG.md",
        "AGENTS.md",
        "CONTRIBUTING.md",
        "SECURITY.md",
        ".agents/skills/openshell-appsandbox/SKILL.md",
        *(f"docs/{name}" for name in PUBLIC_DOCS),
        "source-manifest.json",
    ]
    for name in required:
        path = root / name
        if path.is_symlink() or not path.is_file():
            raise ValueError(f"Incomplete release: {name}")
    for name in TOOLS:
        if not os.access(root / "bin" / name, os.X_OK):
            raise ValueError(f"Release tool is not executable: {name}")
    check_public_docs(root / "docs")
    if not list((root / "lib").glob("libz3*.dylib")):
        raise ValueError("Release is missing its Z3 library")
    installation = root / "installation"
    run(
        "/bin/bash",
        "-c",
        'source "$1"; appsandbox_verify_artifact_manifest "$2" "$3"',
        "release",
        ROOT / "scripts/artifact-guard.sh",
        installation,
        sha256(installation / "artifacts-sha256.txt"),
    )


def write_checksums(root):
    records = [
        f"{sha256(path)}  {path.relative_to(root).as_posix()}\n"
        for path in files(root)
        if path != root / CHECKSUMS
    ]
    (root / CHECKSUMS).write_text("".join(records))


def verify_checksums(root):
    expected = "".join(
        f"{sha256(path)}  {path.relative_to(root).as_posix()}\n"
        for path in files(root)
        if path != root / CHECKSUMS
    )
    if (root / CHECKSUMS).read_text() != expected:
        raise ValueError("Release file inventory or checksum differs")


def dependencies(path):
    return [
        line.strip().split(" (compatibility version", 1)[0]
        for line in run("/usr/bin/otool", "-L", path).splitlines()[1:]
    ]


def bundle_z3(output):
    linked = set()
    changed = []
    for name in TOOLS:
        binary = output / "bin" / name
        for dependency in dependencies(binary):
            source = Path(dependency)
            if source.is_absolute() and source.name.startswith("libz3"):
                linked.add(source)
                run(
                    "/usr/bin/install_name_tool",
                    "-change",
                    dependency,
                    f"@loader_path/../lib/{source.name}",
                    binary,
                )
                changed.append(binary)
    if len(linked) != 1:
        raise ValueError(
            f"Expected one matched Z3 library, found {sorted(map(str, linked))}"
        )
    source = linked.pop()
    library = output / "lib" / source.name
    shutil.copy2(source.resolve(strict=True), library)
    # Homebrew bottles can mark dylibs read-only; edit only our staged copy.
    library.chmod(0o755)
    shutil.copy2(
        source.parent.parent / "LICENSE.txt", output / "licenses/Z3-LICENSE.txt"
    )
    run("/usr/bin/install_name_tool", "-id", f"@loader_path/{library.name}", library)
    for path in [library, *set(changed)]:
        run("/usr/bin/codesign", "--force", "--sign", "-", "--timestamp=none", path)


def minimum_macos(path):
    versions = re.findall(
        r"^\s*minos\s+([0-9]+(?:\.[0-9]+)*)\s*$",
        run("/usr/bin/vtool", "-show-build", path),
        re.M,
    )
    if len(versions) != 1:
        raise ValueError(f"Expected one macOS deployment target: {path}")
    return versions[0]


def verify_macho(root):
    root = root.resolve(strict=True)
    minimum_versions = []
    for path in files(root):
        if "Mach-O" not in run("/usr/bin/file", "-b", path):
            continue
        if run("/usr/bin/lipo", "-archs", path) != "arm64":
            raise ValueError(f"Release executable is not arm64: {path}")
        run("/usr/bin/codesign", "--verify", "--strict", path)
        minimum_versions.append(minimum_macos(path))
        for dependency in dependencies(path):
            if dependency.startswith(("/System/Library/", "/usr/lib/")):
                continue
            if dependency.startswith("@loader_path/"):
                target = (path.parent / dependency[len("@loader_path/") :]).resolve(
                    strict=True
                )
                if root not in target.parents or not target.is_file():
                    raise ValueError(f"Dylib escapes the release: {dependency}")
                continue
            raise ValueError(f"Unpackaged dynamic dependency in {path}: {dependency}")
    for name in ("AppSandboxRunner.app", "AssuranceHandler.app"):
        run(
            "/usr/bin/codesign",
            "--verify",
            "--deep",
            "--strict",
            root / "installation" / name,
        )
    return max(minimum_versions, key=lambda version: tuple(map(int, version.split("."))))


def z3_version(root):
    libraries = list((root / "lib").glob("libz3*.dylib"))
    if len(libraries) != 1:
        raise ValueError("Release must contain exactly one Z3 library")
    library = ctypes.CDLL(str(libraries[0].resolve(strict=True)))
    version = [ctypes.c_uint() for _ in range(4)]
    library.Z3_get_version.argtypes = [ctypes.POINTER(ctypes.c_uint)] * 4
    library.Z3_get_version.restype = None
    library.Z3_get_version(*(ctypes.byref(part) for part in version))
    values = [part.value for part in version]
    # z3-sys 0.14's pregenerated enums require the qualified 5.3 ABI.
    if values[:2] != [5, 3]:
        raise ValueError(f"Release requires Z3 5.3; library reports {values}")
    return ".".join(map(str, values))


def source_manifest(source_repo, compatibility_commit):
    if not re.fullmatch(r"[0-9a-f]{40}", compatibility_commit):
        raise ValueError("Compatibility source must be an immutable full commit ID")
    sys.dont_write_bytecode = True
    spec = importlib.util.spec_from_file_location(
        "prepare_native", ROOT / "scripts/prepare-native-upstream.py"
    )
    prepare = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(prepare)
    selected = (
        "Cargo.toml",
        "Cargo.lock",
        "rust-toolchain.toml",
        "LICENSE",
        "crates",
        "proto",
        "scripts",
        "tests/policy-conformance",
    )
    archive = subprocess.check_output(
        [
            "git",
            "--no-replace-objects",
            "-c",
            "tar.umask=0002",
            "-C",
            str(source_repo),
            "archive",
            "--format=tar",
            compatibility_commit,
            *selected,
        ]
    )
    inventory = {}
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:") as source:
        for member in source:
            name = member.name.rstrip("/")
            mode = member.mode & ~0o022
            if member.isdir():
                record = ["directory", mode]
            elif member.issym():
                record = ["symlink", 0o777, member.linkname]
            elif member.isfile():
                record = [
                    "file",
                    mode,
                    hashlib.sha256(source.extractfile(member).read()).hexdigest(),
                ]
            else:
                raise ValueError(f"Unsupported compatibility archive member: {name}")
            inventory[name] = record
    native = ROOT / ".upstream/OpenShell-native"
    if inventory != prepare.inventory(native):
        raise ValueError(
            "Compatibility branch does not match the exact prepared native source"
        )
    patches = {
        path.name: sha256(path)
        for path in sorted((ROOT / "patches/OpenShell").glob("*.patch"))
    }
    version = re.search(
        r'^version = "([^"]+)"$', (ROOT / "Cargo.toml").read_text(), re.M
    )[1]
    return {
        "driver": {
            "repository": "ai-openshell/driver-macos-appsandbox",
            "version": version,
            "commit": run("git", "-C", ROOT, "rev-parse", "HEAD"),
            "cargo_lock_sha256": sha256(ROOT / "Cargo.lock"),
        },
        "openshell": {
            "base_commit": (ROOT / "UPSTREAM_REVISION").read_text().strip(),
            "compatibility_commit": compatibility_commit,
            "compatibility_tree": run(
                "git",
                "-C",
                source_repo,
                "rev-parse",
                f"{compatibility_commit}^{{tree}}",
            ),
            "compatibility_url": f"https://github.com/ai-openshell/openshell/commit/{compatibility_commit}",
            "patches": patches,
            "patchset_sha256": prepare.digest(patches),
            "derived_inventory_sha256": prepare.digest(inventory),
            "cargo_lock_sha256": sha256(native / "Cargo.lock"),
            "version_metadata": "Source archive uses the package version; this manifest identifies the patched source.",
        },
        "build": {
            "rustc": run("rustup", "run", "1.95.0", "rustc", "--version"),
            "workflow_run": os.environ.get("GITHUB_RUN_ID"),
            "source_ref": os.environ.get("GITHUB_REF"),
            "architecture": platform.machine(),
            "signing": "ad hoc",
            "notarized": False,
        },
        "runtime": {
            "host_qualification_required": True,
            "architecture": "arm64",
            "root_helper_and_fda_required": True,
        },
    }


def verify(root):
    root = root.resolve(strict=True)
    verify_checksums(root)
    check_layout(root)
    minimum = verify_macho(root)
    recorded = json.loads((root / "source-manifest.json").read_text())
    if recorded["runtime"].get("minimum_macos") != minimum:
        raise ValueError("Recorded minimum macOS differs from the release binaries")
    if recorded["build"].get("z3_version") != z3_version(root):
        raise ValueError("Recorded Z3 version differs from the release library")
    # A relocated copy proves setup does not need the build directory or Homebrew.
    with tempfile.TemporaryDirectory(prefix="appsandbox-release-smoke-") as temporary:
        stage = Path(temporary)
        relocated = stage / "bundle"
        shutil.copytree(root, relocated)
        (stage / "home").mkdir()
        environment = {
            "HOME": str(stage / "home"),
            "XDG_CONFIG_HOME": str(stage / "config"),
            "PATH": "/usr/bin:/bin:/usr/sbin:/sbin",
        }
        for name in TOOLS:
            print(run(relocated / "bin" / name, "--version", env=environment))
        run(
            relocated / "installation/openshell-driver-appsandbox",
            "--help",
            env=environment,
        )
        run(
            relocated / "bin/openshell-gateway",
            "generate-certs",
            "--output-dir",
            stage / "tls",
            "--server-san",
            "localhost",
            env=environment,
        )
        if not (stage / "tls/ca.crt").is_file():
            raise ValueError("Relocated gateway did not generate certificates")


def build(args):
    if platform.system() != "Darwin" or platform.machine() != "arm64":
        raise ValueError("Release packaging requires an Apple silicon Mac")
    output = args.output_dir
    if not output.is_absolute() or output.exists() or output.is_symlink():
        raise ValueError("Output must be a new absolute directory")
    for source in (args.installation_dir, args.openshell_bin_dir):
        if source.resolve() == output or source.resolve() in output.parents:
            raise ValueError("Output must not be inside an input directory")
    output.mkdir(parents=True)
    shutil.copytree(args.installation_dir, output / "installation", symlinks=True)
    for name in ("bin", "lib", "scripts", "deploy", "licenses"):
        (output / name).mkdir()
    for name in TOOLS:
        source = args.openshell_bin_dir / name
        if (
            source.is_symlink()
            or not source.is_file()
            or not os.access(source, os.X_OK)
        ):
            raise ValueError(f"Missing matched OpenShell tool: {name}")
        shutil.copy2(source, output / "bin" / name)
    for name in ("install.sh", "setup-operator.sh", "operator-status.py", "helper-admin.sh", "e2e-lifecycle.sh", "e2e-parity.py", "accept-installed-release.py", "e2e-codex.py", "e2e-recovery.py", "e2e-host-resources.py"):
        shutil.copy2(ROOT / "scripts" / name, output / "scripts" / name)
    for name in EXAMPLES:
        source = ROOT / "examples" / name
        if source.is_symlink() or not source.is_file() or source.parent.is_symlink():
            raise ValueError(f"Missing regular example file: {name}")
        destination = output / "examples" / name
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source, destination)
    for name in DEPLOY:
        shutil.copy2(ROOT / "deploy" / name, output / "deploy" / name)
    for name in ("LICENSE", "README.md", "CHANGELOG.md", "AGENTS.md", "CONTRIBUTING.md", "SECURITY.md"):
        shutil.copy2(ROOT / name, output / name)
    shutil.copytree(
        ROOT / ".agents/skills/openshell-appsandbox",
        output / ".agents/skills/openshell-appsandbox",
    )
    copy_public_docs(ROOT / "docs", output / "docs")
    shutil.copy2(
        ROOT / ".upstream/OpenShell-native/LICENSE",
        output / "licenses/OpenShell-LICENSE",
    )
    bundle_z3(output)
    provenance = source_manifest(args.source_repo, args.compatibility_commit)
    provenance["build"]["z3_version"] = z3_version(output)
    provenance["runtime"]["minimum_macos"] = verify_macho(output)
    (output / "source-manifest.json").write_text(
        json.dumps(provenance, indent=2) + "\n"
    )
    check_layout(output)
    write_checksums(output)
    verify_checksums(output)
    print(f"Complete release bundle: {output}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    package = commands.add_parser("build")
    for name in ("installation-dir", "openshell-bin-dir", "source-repo", "output-dir"):
        package.add_argument("--" + name, required=True, type=Path)
    package.add_argument("--compatibility-commit", required=True)
    check = commands.add_parser("verify")
    check.add_argument("directory", type=Path)
    args = parser.parse_args()
    if args.command == "build":
        build(args)
    else:
        verify(args.directory)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        sys.exit(f"Release packaging failed: {error}")
