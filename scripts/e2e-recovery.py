#!/usr/bin/env python3
# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Opt-in installed recovery checks. Never reboots or restarts the root helper.

gateway/driver restart the selected operator LaunchAgent. helper-prepare and
reboot-prepare leave one named test sandbox and a durable checkpoint; perform
the stated local action and run resume. Existing sandboxes must be Stopped.
"""

import argparse
import datetime
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time
import uuid

sys.dont_write_bytecode = True
SPEC = importlib.util.spec_from_file_location(
    "installed_acceptance", Path(__file__).with_name("accept-installed-release.py"))
installed = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(installed)


def boot_session():
    return subprocess.check_output(["/usr/sbin/sysctl", "-n", "kern.bootsessionuuid"], text=True).strip()


def service_pid(label):
    text = subprocess.check_output(["/bin/launchctl", "print", label], text=True, timeout=30)
    match = re.search(r"^\s*pid = (\d+)\s*$", text, re.M)
    if not match:
        raise RuntimeError(f"Service is not running: {label}")
    return int(match[1])


def load_checkpoint(path, bundle, operator_uid):
    value = json.loads(path.read_text())
    if (value.get("operator_uid") != operator_uid
            or value.get("bundle_manifest_sha256") != installed.sha256(bundle / "source-manifest.json")
            or not re.fullmatch(r"r-[a-f0-9]{12}", value.get("name", ""))
            or not isinstance(value.get("uid"), int) or not 62000 <= value["uid"] <= 62999
            or value.get("mode") not in ("helper-prepare", "reboot-prepare")):
        raise ValueError("Checkpoint does not identify this operator, release and owned test sandbox")
    return value


def wait_exec(check, label, name, *command):
    deadline = time.monotonic() + 90
    while True:
        try:
            return check.exec(label, name, *command)
        except RuntimeError:
            if time.monotonic() >= deadline:
                raise
            time.sleep(2)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=["gateway", "driver", "helper-prepare", "reboot-prepare", "resume"])
    parser.add_argument("--bundle", required=True, type=Path)
    parser.add_argument("--output-dir", required=True, type=Path)
    parser.add_argument("--checkpoint", type=Path)
    parser.add_argument("--gateway", default="appsandbox")
    parser.add_argument("--workspace", default="default")
    args = parser.parse_args()
    if os.getuid() == 0:
        parser.error("run as the logged-in operator")
    args.output_dir.mkdir(parents=True, exist_ok=False)
    args.output_dir.chmod(0o700)
    bundle = args.bundle.resolve()
    check = installed.Acceptance(bundle, args.output_dir.resolve(), args.gateway, args.workspace)
    check.receipt.update(suite="recovery", mode=args.mode,
                         recovery_script_sha256=installed.sha256(Path(__file__)))
    pending = False
    before = None
    try:
        check.verify()
        before = check.names()
        if args.mode == "resume":
            if args.checkpoint is None:
                parser.error("resume requires --checkpoint")
            checkpoint = load_checkpoint(args.checkpoint, bundle, os.getuid())
            name, uid = checkpoint["name"], checkpoint["uid"]
            if checkpoint["mode"] == "reboot-prepare":
                if checkpoint["boot_session"] == boot_session():
                    raise RuntimeError("No reboot observed; the pending test was retained")
            elif checkpoint["helper_pid"] == service_pid("system/com.nvidia.openshell.appsandbox"):
                raise RuntimeError("No helper restart observed; the pending test was retained")
            # Adopt cleanup authority only after the checkpoint and actual
            # recovery action have been verified.
            check.created[name] = uid
            before = set(checkpoint["preexisting_sandboxes"])
            check.wait_phase(name, "Stopped", timeout=180)
            if uid in installed.read_process_uids():
                raise RuntimeError("Recovery reported Stopped with remaining account processes")
            check.openshell("recovery-start", "sandbox", "start", name)
            check.wait_phase(name, "Ready")
        else:
            for existing in before:
                check.phase(existing, "Stopped")
            name = "r-" + uuid.uuid4().hex[:12]
            check.created[name] = None
            check.openshell("recovery-create", "sandbox", "create", "--name", name,
                            "--from", "appsandbox:offline", "--policy", bundle / "deploy/native-policy.yaml",
                            "--detach", "--no-tty", "--no-auto-providers", "--", "/bin/sh", "-c",
                            "echo $$ > main.pid; exec /bin/sleep 3600")
            uid = int(check.exec("recovery-uid", name, "/usr/bin/id", "-u").strip())
            if not 62000 <= uid <= 62999:
                raise RuntimeError("Recovery fixture is not using a dedicated account")
            check.created[name] = uid
            marker = "recovery-" + uuid.uuid4().hex
            check.exec("recovery-write", name, "/bin/sh", "-c", f"printf %s {marker} > retained")
            checkpoint = {"operator_uid": os.getuid(), "name": name, "uid": uid, "marker": marker,
                          "mode": args.mode, "boot_session": boot_session(),
                          "helper_pid": service_pid("system/com.nvidia.openshell.appsandbox"),
                          "bundle_manifest_sha256": installed.sha256(bundle / "source-manifest.json"),
                          "preexisting_sandboxes": sorted(before),
                          "main_pid": check.exec("recovery-main-pid", name, "/bin/cat", "main.pid").strip()}
            checkpoint_path = args.output_dir / "checkpoint.json"
            checkpoint_path.write_text(json.dumps(checkpoint, indent=2) + "\n")
            if args.mode.endswith("-prepare"):
                pending = True
                check.receipt.update(result="pending_local_action", checkpoint=str(checkpoint_path), uid=uid)
                action = ("Restart this Mac and log in again" if args.mode == "reboot-prepare" else
                          "Run: sudo launchctl kickstart -k system/com.nvidia.openshell.appsandbox")
                print(action + "; then run resume with this checkpoint.", flush=True)
                return
            label = f"gui/{os.getuid()}/com.nvidia.openshell.appsandbox.{args.mode}"
            previous_pid = service_pid(label)
            check.run("restart-" + args.mode, ["/bin/launchctl", "kickstart", "-k", label])
            if service_pid(label) == previous_pid:
                raise RuntimeError("LaunchAgent restart did not change its process")
            check.receipt["service_pid_changed"] = True

        actual_uid = int(wait_exec(check, "recovered-uid", name, "/usr/bin/id", "-u").strip())
        actual_marker = check.exec("recovered-data", name, "/bin/cat", "retained").strip()
        actual_main = check.exec("recovered-main-pid", name, "/bin/cat", "main.pid").strip()
        if actual_uid != uid or actual_marker != checkpoint["marker"]:
            raise RuntimeError("Recovery changed the retained account or lost its data")
        if args.mode != "resume" and actual_main != checkpoint["main_pid"]:
            raise RuntimeError("An operator service restart replayed the workload")
        if (args.mode == "resume" and checkpoint["mode"] == "helper-prepare"
                and actual_main == checkpoint["main_pid"]):
            raise RuntimeError("Helper recovery did not launch a fresh runtime")
        check.receipt.update(result="passed", uid=uid, retained_account_and_data=True)
    except Exception as error:
        check.receipt.update(result="failed", error=str(error))
        raise
    finally:
        try:
            if not pending:
                check.cleanup()
            if before is not None and not before.issubset(check.names()):
                raise RuntimeError("A preexisting sandbox disappeared")
        except Exception as error:
            check.receipt.update(result="failed", cleanup_error=str(error))
            raise
        finally:
            check.receipt["finished_at"] = datetime.datetime.now(datetime.timezone.utc).isoformat()
            check.save()
            print("Receipt:", check.output / "receipt.json", flush=True)


if __name__ == "__main__":
    main()
