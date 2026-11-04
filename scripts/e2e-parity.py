#!/usr/bin/env python3
# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Check the parity paths against an installed candidate on a qualified Mac.

Creates three uniquely named sandboxes (four with --network) and deletes only
those resources. Each create consumes a non-reusable dedicated account ID.
"""

import argparse
import json
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import time
import uuid


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cli", default="openshell")
    parser.add_argument("--gateway", default="appsandbox")
    parser.add_argument("--workspace", default="default")
    parser.add_argument("--network", action="store_true", help="also test the explicit TLS proxy against example.com and deny example.org")
    parser.add_argument("--toolchain", action="store_true", help="also compile and execute a native C program (requires Command Line Tools)")
    parser.add_argument("--budgets", action="store_true", help="also test sampled CPU/RSS budgets with active and idle workloads (requires Command Line Tools Python)")
    parser.add_argument("--receipt-file", type=Path, help="write resource identities for cleanup by an acceptance parent")
    parser.add_argument("--name-prefix", help="reserved unique prefix supplied by the acceptance parent")
    args = parser.parse_args()
    cli = shutil.which(args.cli)
    if cli is None:
        parser.error("the pinned openshell CLI must be available")
    policy = Path(__file__).resolve().parents[1] / "deploy/native-policy.yaml"
    # The pinned gateway limits sandbox names, including suffixes, to 19 bytes.
    prefix = args.name_prefix or "p-" + uuid.uuid4().hex[:8]
    if re.fullmatch(r"p-[a-f0-9]{8}", prefix) is None:
        parser.error("name prefix must be p- followed by eight hexadecimal characters")
    created = []
    uids = {}
    templates = []
    cleanup_complete = False

    def checkpoint():
        if args.receipt_file:
            temporary = args.receipt_file.with_suffix(".tmp")
            temporary.write_text(json.dumps({"prefix": prefix, "sandboxes": created,
                                             "uids": uids, "templates": templates,
                                             "cleanup_complete": cleanup_complete}, indent=2) + "\n")
            temporary.replace(args.receipt_file)

    checkpoint()

    def run(command, *, input=None):
        result = subprocess.run(command, input=input, capture_output=True,
                                text=True, timeout=180)
        if result.returncode:
            raise RuntimeError(f"{command[0]} failed ({result.returncode}): {result.stderr}")
        return result.stdout

    def openshell(*command, input=None):
        return run([cli, "--gateway", args.gateway, "--workspace", args.workspace,
                    *map(str, command)], input=input)

    def create(name, *options, input=None, image="appsandbox:offline", policy_file=policy, template=None):
        # Record before the call so a timeout or lost create reply is cleaned up.
        created.append(name)
        checkpoint()
        source = ["--template", template] if template else ["--from", image]
        output = openshell("sandbox", "create", "--name", name, *source,
                         "--policy", policy_file,
                         "--no-auto-providers",
                         "--label", "openshell.ai/sandbox-attachable=true",
                         "--label", f"openshell.ai/sandbox-attachable-workspace={args.workspace}",
                         *options, input=input)
        if "--detach" in options:
            uid = int(execute(name, "/usr/bin/id", "-u").strip())
            if not 62000 <= uid <= 62999:
                raise RuntimeError("workload did not use a dedicated UID")
            uids[name] = uid
            checkpoint()
        return output

    def execute(name, *command, tty=False):
        return openshell("sandbox", "exec", name, "--tty" if tty else "--no-tty",
                         "--no-login-shell", "--", *command)

    def phase(name):
        return json.loads(openshell("sandbox", "get", name, "-o", "json"))["phase"]

    def budget_checks():
        for axis, flag, value, workload in [
            ("cpu", "--cpu-time-budget", "12s",
             "while :; do :; done"),
            ("rss", "--resident-memory-budget-bytes", str(128 * 1024 * 1024),
             "exec /Library/Developer/CommandLineTools/usr/bin/python3 -c "
             "'import time; data=bytearray(256*1024*1024); time.sleep(90)'"),
        ]:
            template = prefix + "-" + axis
            templates.append(template)
            checkpoint()
            openshell("sandbox", "template", "create", template,
                      "--image", "appsandbox:offline", flag, value)
            idle = prefix + "-" + axis + "-idle"
            active = prefix + "-" + axis + "-busy"
            for name in [idle, active]:
                create(name, "--detach", "--no-tty", "--", "/bin/sleep", "3600",
                       template=template)
            command = [cli, "--gateway", args.gateway, "--workspace", args.workspace,
                       "sandbox", "exec", active, "--no-tty", "--no-login-shell",
                       "--", "/bin/sh", "-c", workload]
            process = subprocess.Popen(command, stdin=subprocess.DEVNULL,
                                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            try:
                deadline = time.monotonic() + 60
                while phase(active) == "Ready":
                    if time.monotonic() > deadline:
                        raise RuntimeError(f"{axis} workload was not terminated by its sampled budget")
                    time.sleep(0.5)
                process.wait(timeout=20)
                if phase(idle) != "Ready":
                    raise RuntimeError(f"{axis} idle control did not remain Ready")
                # The supervisor's exit is observed before the helper finishes
                # its whole-UID cleanup. Wait for the kernel inventory too.
                cleanup_deadline = time.monotonic() + 30
                while uids[active] in set(map(int, run(["/bin/ps", "-axo", "uid="]).split())):
                    if time.monotonic() >= cleanup_deadline:
                        raise RuntimeError(f"{axis} workload UID still has processes")
                    time.sleep(0.5)
                print(f"Sampled {axis} budget terminated active workload; idle control remained Ready.", flush=True)
            finally:
                if process.poll() is None:
                    process.terminate()
                    try:
                        process.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait(timeout=10)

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
            scp_received = directory / "scp.txt"
            run(["/usr/bin/scp", "-q", "-F", str(config), str(source), f"{alias}:scp.txt"])
            run(["/usr/bin/scp", "-q", "-F", str(config), f"{alias}:scp.txt", str(scp_received)])
            if scp_received.read_bytes() != source.read_bytes():
                raise RuntimeError("SCP contents differ")

        generated = execute(name, "/bin/sh", "-c",
                            "printf '#!/bin/sh\\nprintf GENERATED_OK\\n' > generated.sh; "
                            "chmod +x generated.sh; ./generated.sh; "
                            "cp /usr/bin/true copied-true; ./copied-true")
        if generated.strip() != "GENERATED_OK":
            raise RuntimeError("generated script or copied executable failed")
        if args.toolchain:
            compiled = execute(name, "/bin/sh", "-c",
                               "printf '#include <stdio.h>\\nint main(void){puts(\"COMPILED_OK\");}\\n' "
                               "> hello.c && clang hello.c -o hello && ./hello")
            if compiled.strip() != "COMPILED_OK":
                raise RuntimeError("native compilation or generated executable failed")
            print("Native compilation and generated executable passed.", flush=True)

        execute(name, "/bin/rm", "main.txt")
        openshell("sandbox", "stop", name)
        openshell("sandbox", "start", name)
        if int(execute(name, "/usr/bin/id", "-u").strip()) != uids[name]:
            raise RuntimeError("restart changed the dedicated UID")
        if execute(name, "/usr/bin/printenv", "PARITY_VALUE").strip() != "retained":
            raise RuntimeError("restart lost the create environment")
        if execute(name, "/bin/cat", "main.txt").strip() != "retained":
            raise RuntimeError("restart lost the main terminal")
        print("Environment, main/exec terminals, transfers, SFTP/SCP, generated files and restart passed.", flush=True)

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
                        input="printf 'FOREGROUND_UID='; /usr/bin/id -u\nprintf 'FOREGROUND_READY\\n'\nexit\n")
        if "FOREGROUND_READY" not in output.splitlines():
            raise RuntimeError("foreground shell did not receive its input")
        identity = re.search(r"^FOREGROUND_UID=(62[0-9]{3})$", output, re.M)
        if identity is None:
            raise RuntimeError("foreground shell did not report a dedicated UID")
        uids[prefix + "-fg"] = int(identity[1])
        checkpoint()
        name = prefix + "-scratch"
        create(name, "--detach", "--no-tty")
        if execute(name, "/bin/sh", "-c", "printf SCRATCH_READY").strip() != "SCRATCH_READY":
            raise RuntimeError("default scratch shell did not remain available for exec")
        print("Foreground command and persistent scratch shell passed.", flush=True)
        if args.budgets:
            budget_checks()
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
        # Delete is asynchronous. API acceptance is not proof of account or
        # process cleanup; wait for the actual inventory to lose our resources.
        deadline = time.monotonic() + 60
        while True:
            remaining = set(openshell("sandbox", "list", "--names").split()).intersection(created)
            accounts = {int(fields[1]) for line in run(["/usr/bin/dscl", ".", "-list", "/Users", "UniqueID"]).splitlines()
                        if len(fields := line.split()) == 2 and fields[1].isdigit()}
            processes = set(map(int, run(["/bin/ps", "-axo", "uid="]).split()))
            owned = set(uids.values())
            if not remaining and not owned.intersection(accounts | processes):
                break
            if time.monotonic() >= deadline:
                failures.append(f"resources remain: names={sorted(remaining)}, UIDs={sorted(owned.intersection(accounts | processes))}")
                break
            time.sleep(0.5)
        for name in reversed(templates):
            try:
                openshell("sandbox", "template", "delete", name)
            except Exception as error:
                failures.append(f"template {name}: {error}")
        if failures:
            raise RuntimeError("sandbox cleanup failed: " + "; ".join(failures))
        cleanup_complete = True
        checkpoint()
        print("All test sandboxes, accounts and processes were removed.", flush=True)


if __name__ == "__main__":
    main()
