#!/usr/bin/env python3
# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Check the parity paths against an installed candidate on a qualified Mac.

Creates three uniquely named sandboxes (four with --network) and deletes only
those resources. Each create consumes a non-reusable dedicated account ID.
"""

import argparse
from pathlib import Path
import shutil
import subprocess
import tempfile
import uuid


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cli", default="openshell")
    parser.add_argument("--gateway", default="appsandbox")
    parser.add_argument("--workspace", default="default")
    parser.add_argument("--network", action="store_true", help="also test the explicit TLS proxy against example.com and deny example.org")
    args = parser.parse_args()
    cli = shutil.which(args.cli)
    if cli is None:
        parser.error("the pinned openshell CLI must be available")
    policy = Path(__file__).resolve().parents[1] / "deploy/native-policy.yaml"
    # The pinned gateway limits sandbox names, including suffixes, to 19 bytes.
    prefix = "p-" + uuid.uuid4().hex[:8]
    created = []

    def run(command, *, input=None):
        result = subprocess.run(command, input=input, capture_output=True,
                                text=True, timeout=180)
        if result.returncode:
            raise RuntimeError(f"{command[0]} failed ({result.returncode}): {result.stderr}")
        return result.stdout

    def openshell(*command, input=None):
        return run([cli, "--gateway", args.gateway, "--workspace", args.workspace,
                    *map(str, command)], input=input)

    def create(name, *options, input=None, image="appsandbox:offline", policy_file=policy):
        # Record before the call so a timeout or lost create reply is cleaned up.
        created.append(name)
        return openshell("sandbox", "create", "--name", name, "--from",
                         image, "--policy", policy_file,
                         "--no-auto-providers",
                         "--label", "openshell.ai/sandbox-attachable=true",
                         "--label", f"openshell.ai/sandbox-attachable-workspace={args.workspace}",
                         *options, input=input)

    def execute(name, *command, tty=False):
        return openshell("sandbox", "exec", name, "--tty" if tty else "--no-tty",
                         "--no-login-shell", "--", *command)

    try:
        name = prefix + "-main"
        create(name, "--detach", "--tty", "--env", "PARITY_VALUE=retained",
               "--", "/bin/sh", "-c",
               'test -t 0 && printf "%s\\n" "$PARITY_VALUE" > main.txt; exec /bin/sleep 3600')
        if execute(name, "/bin/cat", "main.txt").strip() != "retained":
            raise RuntimeError("main process did not receive its terminal and environment")
        if execute(name, "/usr/bin/printenv", "PARITY_VALUE").strip() != "retained":
            raise RuntimeError("exec did not inherit the create environment")
        if execute(name, "/bin/sh", "-c", 'test -t 0 && printf "TTY_OK\\n"', tty=True).strip() != "TTY_OK":
            raise RuntimeError("exec terminal did not work")

        with tempfile.TemporaryDirectory(prefix="appsandbox-parity-") as temporary:
            directory = Path(temporary)
            source = directory / "input.txt"
            source.write_text("native transfer round trip\n")
            openshell("sandbox", "upload", name, source, "input.txt")
            downloaded = directory / "downloaded.txt"
            openshell("sandbox", "download", name, "input.txt", downloaded)
            if downloaded.read_bytes() != source.read_bytes():
                raise RuntimeError("upload/download contents differ")
            config = directory / "ssh_config"
            config.write_text(openshell("sandbox", "ssh-config", name))
            alias = next(line.split()[1] for line in config.read_text().splitlines()
                         if line.startswith("Host "))
            received = directory / "sftp.txt"
            # Generated temporary paths have no quoting-sensitive characters.
            batch = (f'put "{source}" sftp.txt\nget sftp.txt "{received}"\n'
                     'mkdir incoming\nrename sftp.txt incoming/moved.txt\n'
                     'ls incoming\nrm incoming/moved.txt\nrmdir incoming\n')
            run(["/usr/bin/sftp", "-q", "-b", "-", "-F", str(config), alias], input=batch)
            if received.read_bytes() != source.read_bytes():
                raise RuntimeError("SFTP contents differ")

        execute(name, "/bin/rm", "main.txt")
        openshell("sandbox", "stop", name)
        openshell("sandbox", "start", name)
        if execute(name, "/usr/bin/printenv", "PARITY_VALUE").strip() != "retained":
            raise RuntimeError("restart lost the create environment")
        if execute(name, "/bin/cat", "main.txt").strip() != "retained":
            raise RuntimeError("restart lost the main terminal")
        print("Environment, main/exec terminals, transfers, SFTP and restart passed.", flush=True)

        if args.network:
            name = prefix + "-network"
            network_policy = policy.with_name("native-network-policy.yaml")
            create(name, "--detach", "--no-tty", "--", "/bin/sleep", "3600",
                   image="appsandbox:native", policy_file=network_policy)
            result = execute(name, "/usr/bin/curl", "--fail", "--silent", "--show-error",
                             "--max-time", "30", "https://example.com/")
            if "Example Domain" not in result:
                raise RuntimeError("allowed HTTPS endpoint did not complete through the native proxy")
            execute(name, "/bin/sh", "-c",
                    "if /usr/bin/curl --fail --silent --max-time 10 https://example.org/; then exit 1; fi")
            execute(name, "/bin/sh", "-c",
                    "if /usr/bin/curl --noproxy '*' --fail --silent --max-time 3 https://example.com/; then exit 1; fi")
            print("Native TLS proxy allow/deny and direct-network refusal passed.")
        output = create(prefix + "-fg", "--no-tty", "--", "/bin/sh",
                        input="printf 'FOREGROUND_READY\\n'\nexit\n")
        if "FOREGROUND_READY" not in output.splitlines():
            raise RuntimeError("foreground shell did not receive its input")
        name = prefix + "-scratch"
        create(name, "--detach", "--no-tty")
        if execute(name, "/bin/sh", "-c", "printf SCRATCH_READY").strip() != "SCRATCH_READY":
            raise RuntimeError("default scratch shell did not remain available for exec")
        print("Foreground command and persistent scratch shell passed.", flush=True)
    finally:
        failures = []
        for name in reversed(created):
            try:
                result = subprocess.run([cli, "--gateway", args.gateway, "--workspace", args.workspace,
                                         "sandbox", "delete", name],
                                        capture_output=True, text=True, timeout=180)
            except subprocess.TimeoutExpired:
                failures.append(f"{name}: deletion timed out")
                continue
            if result.returncode and "not found" not in result.stderr.lower():
                failures.append(f"{name}: {result.stderr.strip()}")
        if failures:
            raise RuntimeError("sandbox cleanup failed: " + "; ".join(failures))


if __name__ == "__main__":
    main()
