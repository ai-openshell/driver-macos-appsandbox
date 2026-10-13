"""Compare a fixed C arithmetic workload locally and in an existing OpenShell VM.

Compute time is measured inside each workload. End-to-end times also include
the CLI, gateway, and exec relay for the VM, so they are not an equal driver
comparison. This script never stops or reconfigures the supplied sandbox.
"""

import argparse
import datetime
import hashlib
import json
import os
from pathlib import Path
import plistlib
import random
import subprocess
import time
import uuid

from driver import ROOT, summarize


def run(command, timeout=30):
    """Run argument vectors, keeping the caller's selected gateway environment."""
    start = time.perf_counter_ns()
    result = subprocess.run([str(part) for part in command], capture_output=True,
                            text=True, timeout=timeout, close_fds=True)
    elapsed_ms = (time.perf_counter_ns() - start) / 1e6
    if result.returncode:
        raise RuntimeError(f"command failed ({result.returncode}): {result.stderr}")
    return {"stdout": result.stdout.strip(), "stderr": result.stderr.strip(),
            "elapsed_ms": elapsed_ms}


def expected_checksum():
    """Compute the affine recurrence independently in logarithmic time."""
    mask = (1 << 64) - 1
    multiplier, offset, value, remaining = 6364136223846793005, 1, 1, 100000000
    while remaining:
        if remaining & 1:
            value = (multiplier * value + offset) & mask
        offset = (multiplier * offset + offset) & mask
        multiplier = (multiplier * multiplier) & mask
        remaining >>= 1
    return str(value)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--openshell", type=Path, required=True)
    parser.add_argument("--sandbox", required=True)
    parser.add_argument("--remote-workdir", required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--repetitions", type=int, default=20)
    args = parser.parse_args()
    if not 5 <= args.repetitions <= 1000:
        parser.error("repetitions must be between 5 and 1000")
    if not args.remote_workdir.startswith("/"):
        parser.error("remote-workdir must be absolute")
    cli = args.openshell.resolve()
    source = ROOT / "src/cpu_workload.c"
    native = ROOT / "build/cpu-native"
    app = ROOT / "build/AppSandboxCPU.app"
    sandboxed = app / "Contents/MacOS/probe"
    remote_dir = args.remote_workdir.rstrip("/") + "/appsandbox-cpu-" + uuid.uuid4().hex
    remote_source = remote_dir + "/cpu_workload.c"
    remote_binary = remote_dir + "/cpu-workload"
    exec_prefix = [cli, "sandbox", "exec", "--name", args.sandbox, "--no-login-shell", "--"]
    args.output.parent.mkdir(parents=True, exist_ok=True)
    record = {"status": "failed", "started_at": datetime.datetime.now(datetime.UTC).isoformat(),
              "source_sha256": hashlib.sha256(source.read_bytes()).hexdigest(),
              "sha256": {str(path.relative_to(ROOT)): hashlib.sha256(path.read_bytes()).hexdigest()
                         for path in (source, native, sandboxed, ROOT / "compare_vm.py", ROOT / "build-cpu.fish")},
              "samples": [], "remote_fixture": remote_dir,
              "vm_gateway": os.environ.get("OPENSHELL_GATEWAY"), "vm_sandbox": args.sandbox,
              "cpu_comparison": "same C source and -O2, different platform compilers and OS",
              "end_to_end_comparable_driver_paths": False}
    created = False
    try:
        run(["codesign", "--verify", "--strict", app])
        signed = subprocess.run(["codesign", "-d", "--entitlements", ":-", str(app)],
                                capture_output=True, check=True)
        if plistlib.loads(signed.stdout) != {"com.apple.security.app-sandbox": True}:
            raise RuntimeError("unexpected CPU app entitlements")
        record["native_compiler"] = run(["xcrun", "clang", "--version"])
        record["openshell_version"] = run([cli, "--version"])
        record["openshell_sha256"] = hashlib.sha256(cli.read_bytes()).hexdigest()
        record["guest_compiler"] = run([*exec_prefix, "/usr/bin/cc", "--version"])
        run([*exec_prefix, "/bin/mkdir", remote_dir])
        created = True
        run([cli, "sandbox", "upload", "--no-git-ignore", args.sandbox, source, remote_source])
        uploaded = run([*exec_prefix, "/usr/bin/sha256sum", remote_source])["stdout"].split()[0]
        if uploaded != record["source_sha256"]:
            raise RuntimeError("guest source checksum mismatch")
        record["guest_build"] = run([*exec_prefix, "/usr/bin/env", f"TMPDIR={remote_dir}",
                                     "/usr/bin/cc", "-O2", "-Wall", "-Wextra", "-Werror",
                                     remote_source, "-o", remote_binary])
        record["guest_binary_sha256"] = run([*exec_prefix, "/usr/bin/sha256sum", remote_binary])["stdout"].split()[0]
        commands = {"native": [native], "appsandbox": [sandboxed], "microvm": [*exec_prefix, remote_binary]}
        expected = expected_checksum()
        rng = random.Random(3956)
        for trial in range(args.repetitions + 3):
            backends = list(commands)
            rng.shuffle(backends)
            for backend in backends:
                result = run(commands[backend])
                measured = json.loads(result["stdout"])
                if (measured["checksum"] != expected or measured["iterations"] != 100000000
                        or measured["compute_ns"] <= 0):
                    raise RuntimeError("CPU workload validation failed")
                if trial >= 3:
                    record["samples"].append({"backend": backend, "trial": trial - 3,
                                              "compute_ms": measured["compute_ns"] / 1e6, **result})
        record["summary"] = {
            backend: {metric: summarize([sample[metric] for sample in record["samples"]
                                         if sample["backend"] == backend])
                      for metric in ("compute_ms", "elapsed_ms")}
            for backend in commands}
        record["warmups_per_backend"] = 3
        record["random_seed"] = 3956
        record["status"] = "passed_cpu_comparison"
    except Exception as error:
        record["error"] = str(error)
        raise
    finally:
        if created:
            try:
                # Remove exactly the fixture files this invocation owns. A
                # nonempty directory is an error, never a recursive deletion.
                run([*exec_prefix, "/bin/rm", "-f", remote_source, remote_binary])
                run([*exec_prefix, "/bin/rmdir", remote_dir])
                record["remote_cleanup"] = "passed"
            except Exception as error:
                record["remote_cleanup"] = str(error)
                record["status"] = "failed_cleanup"
        record["finished_at"] = datetime.datetime.now(datetime.UTC).isoformat()
        pending = args.output.with_suffix(".pending")
        pending.write_text(json.dumps(record, indent=2) + "\n")
        pending.replace(args.output)
    if record["status"] != "passed_cpu_comparison":
        raise RuntimeError(record["status"])
    print(json.dumps(record["summary"], indent=2))


if __name__ == "__main__":
    main()
