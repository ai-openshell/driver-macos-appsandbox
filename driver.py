"""Exercise a signed App Sandbox runner; this is not an OpenShell RPC server.

Only fixed synthetic workloads are supported. Policy, credentials, and arbitrary
agent commands are intentionally absent until a native supervisor can enforce
the full requested policy and report evidence that OpenShell understands.
"""

import argparse
import datetime
import hashlib
import json
import os
from pathlib import Path
import platform
import plistlib
import random
import re
import socket
import statistics
import subprocess
import tempfile
import time
import uuid


ROOT = Path(__file__).resolve().parent
BUNDLE = ROOT / "build/AppSandboxProbe.app"
IDENTIFIER = "com.nvidia.openshell.appsandbox.probe"


def invoke(command, *, pass_fds=()):
    """Close ambient descriptors and pass a small environment to each probe."""
    started = time.perf_counter_ns()
    result = subprocess.run(
        [str(item) for item in command], capture_output=True, text=True,
        timeout=20, close_fds=True, pass_fds=pass_fds,
        env={"PATH": "/usr/bin:/bin", "HOME": str(Path.home()), "LANG": "C"},
        cwd="/",
    )
    return {"returncode": result.returncode, "stdout": result.stdout.strip(),
            "stderr": result.stderr.strip(),
            "elapsed_ms": (time.perf_counter_ns() - started) / 1e6}


class AppSandboxDriver:
    """Local measurement driver for one App Sandbox identity, without network.

    The shared app container is not a per-session security boundary. This class
    exposes only test workloads and must not accept untrusted agent commands.
    """

    def __init__(self):
        self.native = ROOT / "build/probe-native"
        self.sandboxed = BUNDLE / "Contents/MacOS/probe"
        self.helper = BUNDLE / "Contents/MacOS/helper"
        for target, expected in (
            (BUNDLE, {"com.apple.security.app-sandbox": True}),
            (self.helper, {"com.apple.security.app-sandbox": True,
                           "com.apple.security.inherit": True}),
        ):
            subprocess.run(["codesign", "--verify", "--strict", str(target)], check=True)
            result = subprocess.run(["codesign", "-d", "--entitlements", ":-", str(target)],
                                    capture_output=True, check=True)
            entitlements = plistlib.loads(result.stdout)
            if entitlements != expected:
                raise RuntimeError(f"unexpected entitlements for {target}")

    def command(self, backend, workload):
        """Map fixed workload names to direct argument vectors, never a shell."""
        executable = self.native if backend == "native" else self.sandboxed
        if workload == "noop":
            return [executable]
        if workload == "cpu":
            return [executable, "cpu"]
        if workload == "child":
            helper = self.native if backend == "native" else self.helper
            return [executable, "child", helper, "ready"]
        raise ValueError(f"unsupported workload: {workload}")

    def verify(self, directory):
        """Require native positive controls and explicit EACCES/EPERM denials."""
        results = {}
        fixture = directory / "private.fixture"
        fixture.write_text("synthetic-appsandbox-test\n")
        link = directory / "link.fixture"
        link.symlink_to(fixture)

        def check(name, command, *, denied=False, **kwargs):
            result = invoke(command, **kwargs)
            if denied:
                success = (result["returncode"] == 13 and
                           re.search(r"errno=(?:1|13)$", result["stdout"]) is not None)
            else:
                success = result["returncode"] == 0
            result["passed"] = success
            results[name] = result
            if not success:
                raise RuntimeError(f"{name} failed: {result}")
            return result

        check("native_read", [self.native, "read", fixture])
        check("sandbox_read_denied", [self.sandboxed, "read", fixture], denied=True)
        check("native_symlink", [self.native, "follow", link])
        check("sandbox_symlink_denied", [self.sandboxed, "follow", link], denied=True)
        check("native_write", [self.native, "write", directory / "native-write.fixture"])
        check("sandbox_write_denied", [self.sandboxed, "write", directory / "denied-write.fixture"], denied=True)
        for generations in (1, 2):
            native = [self.native] + [part for _ in range(generations) for part in ("child", self.native)]
            sandboxed = [self.sandboxed] + [part for _ in range(generations) for part in ("child", self.helper)]
            check(f"native_descendant_{generations}", native + ["read", fixture])
            check(f"sandbox_descendant_{generations}_denied", sandboxed + ["read", fixture], denied=True)
            check(f"sandbox_descendant_{generations}_allowed", sandboxed + ["ready"])
        for label, executable in (("native", self.native), ("sandbox", self.sandboxed)):
            with fixture.open("rb") as opened:
                fd = opened.fileno()
                response = check(f"{label}_brokered_fd", [executable, "fd-read", fd], pass_fds=(fd,))
                if response["stdout"] != f"bytes={fixture.stat().st_size}":
                    raise RuntimeError("brokered file contents were not read completely")

        for family_name, family, host in (("ipv4", socket.AF_INET, "127.0.0.1"),
                                           ("ipv6", socket.AF_INET6, "::1")):
            for transport, kind in (("tcp", socket.SOCK_STREAM), ("udp", socket.SOCK_DGRAM)):
                with socket.socket(family, kind) as listener:
                    listener.bind((host, 0))
                    listener.settimeout(3)
                    if kind == socket.SOCK_STREAM:
                        listener.listen(2)
                    args = ["network", family_name, transport, listener.getsockname()[1]]
                    key = f"{family_name}_{transport}"
                    check(f"native_{key}", [self.native, *args])
                    # Receiving the native packet/connection proves the endpoint
                    # exists; a connection-refused result cannot pass denial.
                    if kind == socket.SOCK_STREAM:
                        connection, _ = listener.accept()
                        connection.close()
                    elif listener.recv(16) != b"probe":
                        raise RuntimeError("native UDP positive control missing")
                    check(f"sandbox_{key}_denied", [self.sandboxed, *args], denied=True)
                    check(f"sandbox_child_{key}_denied", [self.sandboxed, "child", self.helper, *args], denied=True)

        # Demonstrate the known identity boundary with a synthetic file. Do not
        # infer that two instances with separate working directories are isolated.
        container = Path.home() / "Library/Containers" / IDENTIFIER / "Data"
        shared = container / f"appsandbox-probe-{uuid.uuid4().hex}.fixture"
        check("app_container_write", [self.sandboxed, "write", shared])
        try:
            check("second_instance_reads_same_container", [self.sandboxed, "read", shared])
        finally:
            check("app_container_cleanup", [self.sandboxed, "remove-fixture", shared])
        return results


def summarize(values):
    """Use the nearest-rank p95 and preserve raw samples for other analyses."""
    ordered = sorted(values)
    return {"n": len(values), "median_ms": statistics.median(values),
            "p95_ms": ordered[(95 * len(values) + 99) // 100 - 1],
            "min_ms": ordered[0], "max_ms": ordered[-1]}


def benchmark(driver, repetitions):
    """Interleave identical native and sandboxed workloads on the same host."""
    rng = random.Random(3956)
    samples = []
    summary = {}
    for workload in ("noop", "cpu", "child"):
        expected = invoke(driver.command("native", workload))["stdout"]
        for index in range(repetitions + 5):
            backends = ["native", "appsandbox"]
            rng.shuffle(backends)
            for backend in backends:
                result = invoke(driver.command(backend, workload))
                if result["returncode"] or result["stdout"] != expected:
                    raise RuntimeError(f"benchmark workload failed: {result}")
                if index >= 5:
                    samples.append({"workload": workload, "backend": backend,
                                    "trial": index - 5, **result})
        summary[workload] = {
            backend: summarize([row["elapsed_ms"] for row in samples
                                if row["workload"] == workload and row["backend"] == backend])
            for backend in ("native", "appsandbox")
        }
    memory = {}
    for backend in ("native", "appsandbox"):
        result = invoke(["/usr/bin/time", "-l", *driver.command(backend, "cpu")])
        if result["returncode"]:
            raise RuntimeError(f"memory sample failed: {result}")
        memory[backend] = result
    return {"summary": summary, "samples": samples, "memory_time_l": memory,
            "warmups_per_workload_backend": 5, "random_seed": 3956,
            "metric": "parent-observed spawn-to-exit wall time including output capture",
            "cold_install_or_first_launch_measured": False}


def main():
    """Write evidence atomically; any failed prerequisite leaves status failed."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--repetitions", type=int, default=30)
    args = parser.parse_args()
    if not 5 <= args.repetitions <= 1000:
        parser.error("repetitions must be between 5 and 1000")
    args.output.parent.mkdir(parents=True, exist_ok=True)
    record = {"started_at": datetime.datetime.now(datetime.UTC).isoformat(),
              "system": platform.platform(), "machine": platform.machine(),
              "status": "failed", "openshell_integrated": False,
              "signing": "ad-hoc; development experiment, not Developer ID distribution"}
    try:
        driver = AppSandboxDriver()
        inputs = [ROOT / "driver.py", ROOT / "src/probe.c", ROOT / "build.fish",
                  ROOT / "entitlements.plist", ROOT / "helper-entitlements.plist",
                  ROOT / "Info.plist", driver.native, driver.sandboxed, driver.helper]
        record["sha256"] = {str(path.relative_to(ROOT)): hashlib.sha256(path.read_bytes()).hexdigest()
                            for path in inputs}
        with tempfile.TemporaryDirectory(prefix="fixtures-", dir=args.output.parent) as temp:
            record["verification"] = driver.verify(Path(temp).resolve())
        record["benchmark"] = benchmark(driver, args.repetitions)
        record["status"] = "passed_scoped_probes"
    except Exception as error:
        record["error"] = str(error)
        raise
    finally:
        record["finished_at"] = datetime.datetime.now(datetime.UTC).isoformat()
        pending = args.output.with_suffix(".pending")
        pending.write_text(json.dumps(record, indent=2) + "\n")
        pending.replace(args.output)
    print(json.dumps(record["benchmark"]["summary"], indent=2))


if __name__ == "__main__":
    main()
