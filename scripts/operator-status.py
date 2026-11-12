#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Read the existing operator installation without changing services or accounts."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import plistlib
import re
import subprocess


INSTALL = Path("/Library/PrivilegedHelperTools/com.nvidia.openshell.appsandbox")


def run(*args):
    return subprocess.run(list(map(str, args)), capture_output=True, text=True, timeout=20)


def sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cli-bin", type=Path)
    args = parser.parse_args()
    healthy = True
    gateway = None
    for service in ("driver", "gateway"):
        label = f"com.nvidia.openshell.appsandbox.{service}"
        plist = Path.home() / "Library/LaunchAgents" / (label + ".plist")
        if not plist.is_file():
            print(f"{service}: LaunchAgent missing; follow prepare/start in docs/install.md")
            healthy = False
            continue
        definition = plistlib.loads(plist.read_bytes())
        binary_name = "openshell-gateway" if service == "gateway" else "openshell-driver-appsandbox"
        binary = next((Path(arg) for arg in definition.get("ProgramArguments", [])
                       if Path(arg).is_absolute() and Path(arg).name == binary_name), None)
        state = run("/bin/launchctl", "print", f"gui/{os.getuid()}/{label}")
        pid = re.search(r"^\s*pid = (\d+)\s*$", state.stdout, re.M)
        if not pid:
            print(f"{service}: not running; inspect ~/Library/Logs/OpenShellAppSandbox/{service}.log")
            healthy = False
            continue
        actual = run("/bin/ps", "-p", pid[1], "-o", "comm=").stdout.strip()
        matches = binary is not None and actual == str(binary) and binary.is_file()
        print(f"{service}: PID {pid[1]}, {actual}" + ("" if matches else " (differs from LaunchAgent)"))
        healthy &= matches
        if service == "gateway" and binary:
            gateway = binary

    cli = args.cli_bin or (gateway.with_name("openshell") if gateway else None)
    if cli is not None and cli.is_file():
        manifest_path = cli.parent.parent / "source-manifest.json"
        if manifest_path.is_file():
            manifest = json.loads(manifest_path.read_text())
            print("bundle driver source: " + str(manifest.get("driver", {}).get("commit", "unknown")))
        installed_manifest = INSTALL / "artifacts-sha256.txt"
        bundle_manifest = cli.parent.parent / "installation/artifacts-sha256.txt"
        if installed_manifest.is_file() and bundle_manifest.is_file():
            matches = sha256(installed_manifest) == sha256(bundle_manifest)
            print("helper manifest: " + ("matches CLI bundle" if matches else "MISMATCH; use matching tools"))
            healthy &= matches
        status = run(cli, "--gateway", "appsandbox", "sandbox", "list")
        print(status.stdout.strip() if status.returncode == 0 else "gateway: unreachable with this CLI; check matching tools and TLS registration")
        healthy &= status.returncode == 0
    else:
        print("CLI: unavailable; supply --cli-bin from the matched release")
        healthy = False

    helper = INSTALL / "appsandbox-helper"
    if helper.is_file():
        # Older bundles have no status RPC. Do not replace it with `qualify`,
        # which changes state and runs probes.
        if "status" not in run(helper, "--help").stdout.split():
            print("qualification/account capacity: unavailable in this helper; available after upgrade")
        else:
            result = run(helper, "status")
            if result.returncode:
                print("helper: status unavailable; inspect the helper service log")
                healthy = False
            else:
                value = json.loads(result.stdout)
                remaining = value["account_capacity"] - value["reserved_accounts"]
                print(f"account capacity: {remaining} remaining, {value['reserved_accounts']} permanently reserved")
                qualification = value.get("qualification")
                print("last qualification: " + (qualification["status"] if qualification else "pending"))
                healthy &= remaining > 0 and qualification is not None and qualification["status"] == "passed"
                print("host inputs are checked again on launch")
    else:
        print("helper: not installed; follow docs/install.md")
        healthy = False
    print("network clients: immutable root-owned executable; explicit HTTP(S) proxy required")
    print("Codex 0.166.0: managed-preference synchronization is incompatible; see docs/workloads.md")
    return 0 if healthy else 1


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, KeyError, subprocess.TimeoutExpired) as error:
        raise SystemExit(f"operator-status: {error}")
