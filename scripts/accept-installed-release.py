#!/usr/bin/env python3
# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Validate an already installed release without replacing tools or workloads.

Download and attest the bundle first. This command requires that exact release
to be installed and the operator gateway to be running. It never installs,
upgrades, restarts services, or deletes an existing sandbox. Each repeat uses
one non-reusable UID; parity uses three more (four with --network).
"""

import argparse
import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time
import uuid


def sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def verify_inventory(root, manifest):
    seen = set()
    for record in manifest.read_text().splitlines():
        match = re.fullmatch(r"([a-f0-9]{64})  (.+)", record)
        if not match:
            raise ValueError(f"Malformed checksum record in {manifest.name}")
        digest, relative = match.groups()
        path = root / relative
        if (relative in seen or Path(relative).is_absolute()
                or any(part in (".", "..") for part in relative.split("/"))
                or not path.is_file() or path.is_symlink()
                or not path.resolve().is_relative_to(root.resolve())
                or sha256(path) != digest):
            raise ValueError(f"Invalid release member: {relative}")
        seen.add(relative)
    if not seen:
        raise ValueError("Empty artifact inventory")
    return len(seen)


def read_accounts():
    output = subprocess.check_output(
        ["/usr/bin/dscl", ".", "-list", "/Users", "UniqueID"],
        text=True, timeout=30)
    return {int(fields[1]) for line in output.splitlines()
            if len(fields := line.split()) == 2
            and fields[0].startswith("_osasb") and fields[1].isdigit()}


def read_process_uids():
    output = subprocess.check_output(["/bin/ps", "-axo", "uid="],
                                     text=True, timeout=30)
    return {int(value) for value in output.split()}


class Acceptance:
    def __init__(self, bundle, output, gateway="appsandbox", workspace="default", secret_values=()):
        self.bundle = bundle
        self.output = output
        self.cli = str(bundle / "bin/openshell")
        self.gateway = gateway
        self.workspace = workspace
        self.created = {}
        self.templates = set()
        self.secret_values = tuple(sorted({value for value in secret_values if value},
                                          key=len, reverse=True))
        self.receipt = {"schema_version": 1, "result": "running", "checks": [],
                        "gateway": gateway, "workspace": workspace,
                        "started_at": datetime.datetime.now(datetime.timezone.utc).isoformat()}

    def redact(self, value):
        for secret in self.secret_values:
            value = value.replace(secret, "[REDACTED]")
        return value

    def save(self):
        temporary = self.output / "receipt.json.tmp"
        def sanitized(value):
            if isinstance(value, str):
                return self.redact(value)
            if isinstance(value, dict):
                return {key: sanitized(item) for key, item in value.items()}
            if isinstance(value, list):
                return [sanitized(item) for item in value]
            return value
        temporary.write_text(json.dumps(sanitized(self.receipt), indent=2) + "\n")
        temporary.replace(self.output / "receipt.json")

    def run(self, label, command, timeout=180, missing_ok=False, env=None, expected_failure=False):
        index = len(self.receipt["checks"]) + 1
        record = {"step": label}
        self.receipt["checks"].append(record)
        self.save()
        started = time.monotonic()
        try:
            result = subprocess.run(command, capture_output=True, text=True, timeout=timeout, env=env)
            record["exit"] = result.returncode
            (self.output / f"{index:02}-{label}.out").write_text(self.redact(result.stdout))
            (self.output / f"{index:02}-{label}.err").write_text(self.redact(result.stderr))
            if expected_failure:
                if not result.returncode:
                    raise RuntimeError(f"{label} unexpectedly succeeded")
                record["expected_failure"] = True
            elif result.returncode and missing_ok and "not found" in result.stderr.lower():
                record["already_absent"] = True
            elif result.returncode:
                raise RuntimeError(f"{label} failed; see {index:02}-{label}.err")
            return result.stdout
        except subprocess.TimeoutExpired:
            record["timed_out"] = True
            raise RuntimeError(f"{label} timed out") from None
        finally:
            record["ms"] = round((time.monotonic() - started) * 1000)
            self.save()
            print(f"{label}: {record}", flush=True)

    def openshell(self, label, *args, missing_ok=False, env=None, expected_failure=False):
        return self.run(label, [self.cli, "--gateway", self.gateway,
                               "--workspace", self.workspace, *map(str, args)], missing_ok=missing_ok,
                        env=env, expected_failure=expected_failure)

    def names(self):
        return set(self.openshell("inventory", "sandbox", "list", "--names").split())

    def exec(self, label, name, *args, expected_failure=False):
        return self.openshell(label, "sandbox", "exec", name, "--no-tty",
                              "--no-login-shell", "--", *args, expected_failure=expected_failure)

    def phase(self, name, expected):
        actual = json.loads(self.openshell("phase", "sandbox", "get", name,
                                           "-o", "json"))["phase"]
        if actual != expected:
            raise RuntimeError(f"{name}: expected {expected}, got {actual}")

    def wait_phase(self, name, expected, timeout=60):
        deadline = time.monotonic() + timeout
        while True:
            actual = json.loads(self.openshell("phase", "sandbox", "get", name,
                                               "-o", "json"))["phase"]
            if actual == expected:
                return
            if time.monotonic() >= deadline:
                raise RuntimeError(f"{name}: expected {expected}, got {actual}")
            time.sleep(0.5)

    def terminal_lifecycle(self, exit_code):
        name = "t-" + uuid.uuid4().hex[:12]
        self.created[name] = None
        # A fresh main process runs only when explicitly started. The retained
        # marker proves stop did not replay a finished command.
        command = (
            "printf x >> starts; "
            "if [ -e finished ]; then exec /bin/sleep 3600; fi; "
            "while [ ! -e finish-now ]; do /bin/sleep 1; done; "
            "printf RETAINED > result; /usr/bin/touch finished; "
            f"exit {exit_code}"
        )
        self.openshell("terminal-create", "sandbox", "create", "--name", name,
                       "--from", "appsandbox:offline", "--policy",
                       self.bundle / "deploy/native-policy.yaml", "--detach",
                       "--no-tty", "--no-auto-providers", "--", "/bin/sh", "-c", command)
        uid = int(self.exec("terminal-uid", name, "/usr/bin/id", "-u").strip())
        if not 62000 <= uid <= 62999:
            raise RuntimeError("Terminal workload did not use a dedicated UID")
        self.created[name] = uid
        self.exec("terminal-finish", name, "/usr/bin/touch", "finish-now")
        terminal_phase = "Completed" if exit_code == 0 else "Error"
        self.wait_phase(name, terminal_phase)
        self.openshell("terminal-stop", "sandbox", "stop", name)
        self.phase(name, "Stopped")
        if uid in read_process_uids():
            raise RuntimeError(f"Terminal stop left processes for UID {uid}")
        self.openshell("terminal-start", "sandbox", "start", name)
        self.phase(name, "Ready")
        if int(self.exec("terminal-restarted-uid", name, "/usr/bin/id", "-u").strip()) != uid:
            raise RuntimeError("Terminal stop/start changed the retained UID")
        if self.exec("terminal-retained-data", name, "/bin/cat", "result").strip() != "RETAINED":
            raise RuntimeError("Terminal stop/start lost retained data")
        if self.exec("terminal-start-count", name, "/bin/cat", "starts").strip() != "xx":
            raise RuntimeError("Stop replayed the main process or explicit start did not run it")
        self.cleanup()
        return {"name": name, "uid": uid, "initial_exit_code": exit_code,
                "terminal_phase": terminal_phase, "result": "passed"}

    def lifecycle(self):
        name = "a-" + uuid.uuid4().hex[:12]
        self.created[name] = None  # Also clean up after a lost create reply.
        self.openshell("create", "sandbox", "create", "--name", name,
                       "--from", "appsandbox:offline", "--policy",
                       self.bundle / "deploy/native-policy.yaml", "--detach",
                       "--no-tty", "--no-auto-providers", "--", "/bin/sleep", "3600")
        self.phase(name, "Ready")
        uid = int(self.exec("exec", name, "/usr/bin/id", "-u").strip())
        if not 62000 <= uid <= 62999:
            raise RuntimeError("Workload did not use a dedicated UID")
        self.created[name] = uid
        self.openshell("stop", "sandbox", "stop", name)
        self.phase(name, "Stopped")
        if uid in read_process_uids():
            raise RuntimeError(f"Processes remain after stop for UID {uid}")
        self.openshell("start", "sandbox", "start", name)
        self.phase(name, "Ready")
        restarted = int(self.exec("exec-after-start", name, "/usr/bin/id", "-u").strip())
        if restarted != uid:
            raise RuntimeError("UID changed across stop/start")
        if self.exec("command-after-start", name, "/bin/sh", "-c",
                     "printf RESTART_EXEC_OK").strip() != "RESTART_EXEC_OK":
            raise RuntimeError("Command execution after start failed")
        self.cleanup()
        return {"name": name, "uid": uid, "result": "passed"}

    def cleanup(self):
        failures = []
        for name, uid in list(self.created.items()):
            try:
                self.openshell("delete", "sandbox", "delete", name, missing_ok=True)
                deadline = time.monotonic() + 60
                while True:
                    absent = name not in self.names()
                    if uid is not None:
                        absent = absent and uid not in read_accounts() and uid not in read_process_uids()
                    if absent:
                        del self.created[name]
                        break
                    if time.monotonic() >= deadline:
                        raise RuntimeError(f"Cleanup incomplete for {name}, UID {uid}")
                    time.sleep(0.5)
            except Exception as error:
                failures.append(str(error))
        for name in list(self.templates):
            try:
                self.openshell("delete-template", "sandbox", "template", "delete", name, missing_ok=True)
                self.templates.remove(name)
            except Exception as error:
                failures.append(str(error))
        if failures:
            raise RuntimeError("; ".join(failures))

    def parity(self, command, prefix):
        registry = self.output / "parity-resources.json"
        try:
            self.run("parity", [*command, "--receipt-file", str(registry),
                                 "--name-prefix", prefix], timeout=1200)
        finally:
            if registry.exists():
                resources = json.loads(registry.read_text())
                if resources["prefix"] != prefix:
                    raise RuntimeError("Parity resource receipt has an unexpected prefix")
                if not resources.get("cleanup_complete"):
                    for name in resources["sandboxes"]:
                        if not name.startswith(prefix + "-"):
                            raise RuntimeError("Parity receipt names an unrelated sandbox")
                        self.created[name] = resources["uids"].get(name)
                    for name in resources["templates"]:
                        if not name.startswith(prefix + "-"):
                            raise RuntimeError("Parity receipt names an unrelated template")
                        self.templates.add(name)

    def verify(self):
        manifest = json.loads((self.bundle / "source-manifest.json").read_text())
        if manifest["driver"]["repository"] != "ai-openshell/driver-macos-appsandbox":
            raise ValueError("Bundle belongs to another repository")
        count = verify_inventory(self.bundle, self.bundle / "release-files-sha256.txt")
        installed = Path("/Library/PrivilegedHelperTools/com.nvidia.openshell.appsandbox")
        expected = sha256(self.bundle / "installation/artifacts-sha256.txt")
        if sha256(installed / "artifacts-sha256.txt") != expected:
            raise ValueError("Installed helper differs from the selected release; upgrade separately")
        installed_count = verify_inventory(installed, installed / "artifacts-sha256.txt")
        # Check the running gateway, not merely its saved LaunchAgent definition.
        service = subprocess.check_output(
            ["/bin/launchctl", "print", f"gui/{os.getuid()}/com.nvidia.openshell.appsandbox.gateway"],
            text=True, timeout=30)
        match = re.search(r"^\s*pid = (\d+)\s*$", service, re.M)
        if not match:
            raise ValueError("Operator gateway is not running")
        program = subprocess.check_output(
            ["/bin/ps", "-p", match[1], "-o", "comm="], text=True, timeout=30).strip()
        if sha256(Path(program)) != sha256(self.bundle / "bin/openshell-gateway"):
            raise ValueError("Running gateway differs from the selected release")
        self.receipt.update({"source_manifest": manifest,
                             "installation_manifest_sha256": expected,
                             "bundle_files_verified": count,
                             "installed_files_verified": installed_count,
                             "host": subprocess.check_output(["/usr/bin/sw_vers"], text=True),
                             "architecture": os.uname().machine,
                             "test_script_sha256": sha256(Path(__file__))})
        self.run("qualification", [str(installed / "appsandbox-helper"), "qualify"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bundle", required=True, type=Path)
    parser.add_argument("--output-dir", required=True, type=Path)
    parser.add_argument("--gateway", default="appsandbox")
    parser.add_argument("--workspace", default="default")
    parser.add_argument("--repeat", type=int, default=2)
    parser.add_argument("--network", action="store_true")
    parser.add_argument("--toolchain", action="store_true")
    parser.add_argument("--budgets", action="store_true")
    parser.add_argument("--terminal", action="store_true",
                        help="also stop/restart Completed and failed-main resources (Alpha6+)")
    args = parser.parse_args()
    if not 1 <= args.repeat <= 10 or os.getuid() == 0:
        parser.error("Run as the operator with --repeat in 1..10")
    args.output_dir.mkdir(parents=True, exist_ok=False)
    acceptance = Acceptance(args.bundle.resolve(strict=True), args.output_dir.resolve(),
                            args.gateway, args.workspace)
    try:
        acceptance.verify()
        before = acceptance.names()
        acceptance.receipt["lifecycle"] = [acceptance.lifecycle() for _ in range(args.repeat)]
        if args.terminal:
            acceptance.receipt["terminal_lifecycle"] = [
                acceptance.terminal_lifecycle(code) for code in (0, 9)]
        parity = Path(__file__).with_name("e2e-parity.py")
        command = [sys.executable, str(parity), "--cli", acceptance.cli,
                   "--gateway", args.gateway, "--workspace", args.workspace]
        command.extend(flag for enabled, flag in [(args.network, "--network"),
                                                   (args.toolchain, "--toolchain"),
                                                   (args.budgets, "--budgets")] if enabled)
        acceptance.receipt["parity_script_sha256"] = sha256(parity)
        acceptance.parity(command, "p-" + uuid.uuid4().hex[:8])
        if not before.issubset(acceptance.names()):
            raise RuntimeError("A preexisting sandbox disappeared during acceptance")
        acceptance.receipt.update(result="passed", preexisting_sandboxes=sorted(before))
    except Exception as error:
        acceptance.receipt.update(result="failed", error=str(error))
        raise
    finally:
        try:
            acceptance.cleanup()
        except Exception as error:
            acceptance.receipt.update(result="failed", cleanup_error=str(error))
            raise
        finally:
            acceptance.receipt["finished_at"] = datetime.datetime.now(datetime.timezone.utc).isoformat()
            acceptance.save()
            print(f"Receipt: {acceptance.output / 'receipt.json'}", flush=True)


if __name__ == "__main__":
    main()
