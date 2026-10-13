# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Measure matched OpenShell lifecycle commands against explicitly owned gateways.

The plan operation is local and never invokes OpenShell. Execution needs
immutable input pins and qualification evidence for every target. Only freshly
named, labelled sandboxes created by this run may be stopped or deleted. The
name-based API requires dedicated gateways with no other lifecycle writers.
"""

import argparse
from contextlib import contextmanager, ExitStack
import datetime
import fcntl
import hashlib
import ipaddress
import json
import math
import os
from pathlib import Path
import platform
import random
import re
import signal
import statistics
import subprocess
import sys
import time
from urllib.parse import urlsplit
import uuid


OWNER_LABEL = "benchmark.openshell.dev/run"
METRICS = (
    "create_cli_ms", "create_to_verified_ready_ms", "exec_before_stop_ms",
    "stop_cli_ms", "stop_to_verified_stopped_ms", "start_cli_ms",
    "start_to_verified_ready_ms", "exec_after_restart_ms", "delete_cli_ms",
    "delete_to_gateway_absence_ms",
)
XDG_NAMES = {"XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME", "XDG_CACHE_HOME"}


def now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def sha256(path):
    with Path(path).open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def write_json(path, value):
    """Replace only this run's record so interrupted runs keep valid JSON."""
    pending = path.with_suffix(path.suffix + ".pending")
    pending.write_text(json.dumps(value, indent=2, allow_nan=False) + "\n")
    pending.replace(path)


def endpoint_key(value):
    """Canonicalize literal addresses without resolving arbitrary DNS aliases."""
    if not isinstance(value, str) or not value or any(c.isspace() or ord(c) < 32 for c in value):
        raise ValueError("gateway endpoint must not contain whitespace or controls")
    parsed = urlsplit(value)
    if (parsed.scheme not in {"https", "http"} or not parsed.hostname
            or parsed.username or parsed.password or parsed.query or parsed.fragment
            or parsed.path not in {"", "/"} or parsed.netloc.endswith(":")):
        raise ValueError("gateway endpoint must be an HTTP(S) origin without credentials")
    host = parsed.hostname.lower()
    if not host.isascii() or "%" in host:
        raise ValueError("gateway host must be unscoped ASCII")
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        # libc accepts shortened, integer, octal and hexadecimal IPv4 forms
        # that ipaddress rejects. Do not let those become unchecked DNS names.
        numeric = r"(?:[0-9]+|0x[0-9a-f]+)(?:\.(?:[0-9]+|0x[0-9a-f]+))*\.?"
        hostname = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*\.?"
        if (":" in host or "[" in parsed.netloc or re.fullmatch(numeric, host)
                or not re.fullmatch(hostname, host)):
            raise ValueError("gateway host is malformed or an ambiguous numeric address")
        host = host.removesuffix(".")
    else:
        if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
            address = address.ipv4_mapped
        host = "loopback" if address.is_loopback else str(address)
    if host == "localhost" or host.endswith(".localhost"):
        host = "loopback"
    port = parsed.port if parsed.port is not None else (443 if parsed.scheme == "https" else 80)
    if not 1 <= port <= 65535:
        raise ValueError("gateway endpoint port must be in 1..65535")
    return parsed.scheme, host, port


@contextmanager
def gateway_writer_locks(config):
    """Serialize cooperating harnesses; this cannot lock other API clients."""
    directory = Path(config["writer_lock_directory"])
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    endpoints = sorted({endpoint_key(target["endpoint"])[1:] for target in config["targets"]})
    with ExitStack() as stack:
        for endpoint in endpoints:
            key = hashlib.sha256(json.dumps(endpoint).encode()).hexdigest()
            # Keep the inode after release; unlinking would let a waiter and a
            # new opener lock different files for the same gateway endpoint.
            descriptor = os.open(directory / (key + ".lock"), os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
            stream = stack.enter_context(os.fdopen(descriptor, "a"))
            try:
                fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as error:
                raise ValueError("another local benchmark holds this gateway writer lock") from error
        yield


def argument_vector(value, field):
    if (not isinstance(value, list) or not value
            or any(not isinstance(part, str) or not part or "\0" in part for part in value)):
        raise ValueError(f"{field} must be a nonempty string argument vector")
    return value


def input_pin(pin, field):
    """A missing pin is a preparation gate, never a reason to hash-and-trust."""
    if not isinstance(pin, dict) or not pin.get("path") or not pin.get("sha256"):
        return f"{field}: reviewed path and SHA-256 are required"
    path = Path(pin["path"])
    if not path.is_absolute() or not path.is_file() or path.is_symlink():
        return f"{field}: pin must name an existing absolute regular file"
    if not re.fullmatch(r"[0-9a-f]{64}", pin["sha256"]):
        return f"{field}: invalid SHA-256"
    if sha256(path) != pin["sha256"]:
        return f"{field}: input differs from the reviewed SHA-256"
    return None


def validate_config(config):
    """Check the plan shape and list incomplete execution inputs separately."""
    if config.get("schema_version") != 1:
        raise ValueError("schema_version must be 1")
    for key, low, high in (("samples", 1, 100), ("warmups", 0, 20)):
        value = config.get(key)
        if type(value) is not int or not low <= value <= high:
            raise ValueError(f"{key} must be an integer in {low}..{high}")
    for key in ("command_timeout_seconds", "state_timeout_seconds", "poll_seconds"):
        value = config.get(key)
        if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or value <= 0:
            raise ValueError(f"{key} must be finite and positive")
    if type(config.get("random_seed")) is not int:
        raise ValueError("random_seed must be an integer")
    for field in ("main_argv", "exec_argv"):
        argument_vector(config.get(field), field)
    if not isinstance(config.get("exec_stdout"), str):
        raise ValueError("exec_stdout must be the exact expected workload output")
    if not isinstance(config.get("expected_cli_version"), str) or not config["expected_cli_version"]:
        raise ValueError("expected_cli_version must be the full pinned --version output")
    if not isinstance(config.get("expected_gateway_version"), str) or not config["expected_gateway_version"]:
        raise ValueError("expected_gateway_version is required")
    # Protection follows the listener, including a different URL scheme that
    # names the same host and port. Status verification still checks the scheme.
    protected = {endpoint_key(value)[1:] for value in config.get("protected_endpoints", [])}
    protected_ports = config.get("protected_ports", [])
    if not isinstance(protected_ports, list) or any(type(port) is not int or not 1 <= port <= 65535 for port in protected_ports):
        raise ValueError("protected_ports must contain integer port numbers")
    protected_gateways = set(config.get("protected_gateways", []))
    gates = [gate for gate in [input_pin(config.get("cli"), "cli")] if gate]
    if config.get("exclusive_gateway_writers") is not True:
        gates.append("exclusive_gateway_writers: dedicated gateways with no other lifecycle writers must be confirmed")
    lock_directory = config.get("writer_lock_directory")
    if not isinstance(lock_directory, str) or not Path(lock_directory).is_absolute():
        gates.append("writer_lock_directory: shared absolute lock directory is required for cooperating harnesses")
    targets = config.get("targets")
    if not isinstance(targets, list) or not targets:
        raise ValueError("targets must be a nonempty list")
    names, endpoints = set(), set()
    for target in targets:
        name = target.get("name", "")
        if not re.fullmatch(r"[a-z][a-z0-9-]{0,11}", name) or name in names:
            raise ValueError("target names must be unique short lowercase identifiers")
        names.add(name)
        endpoint = endpoint_key(target["endpoint"])
        if endpoint[1:] in protected or endpoint[2] in protected_ports or endpoint[1:] in endpoints:
            raise ValueError(f"{name}: target is protected or duplicates another endpoint")
        target_endpoint = endpoint[1:]
        endpoints.add(target_endpoint)
        for key in ("gateway", "workspace", "source", "runtime_context"):
            if not isinstance(target.get(key), str) or not target[key]:
                raise ValueError(f"{name}: {key} must be a nonempty string")
        if target["gateway"] in protected_gateways:
            raise ValueError(f"{name}: gateway is protected")
        env = target.get("environment", {})
        if set(env) != XDG_NAMES or any(not Path(value).is_absolute() for value in env.values()):
            raise ValueError(f"{name}: provide all four absolute XDG directories")
        labels = target.get("labels", {})
        if (not isinstance(labels, dict) or OWNER_LABEL in labels
                or any(not isinstance(k, str) or not isinstance(v, str) or "=" in k for k, v in labels.items())):
            raise ValueError(f"{name}: invalid labels or reserved ownership label")
        for key in ("policy", "qualification"):
            gate = input_pin(target.get(key), f"{name}.{key}")
            if gate:
                gates.append(gate)
        source = target["source"]
        if source != "appsandbox:offline" and not re.search(r"@sha256:[0-9a-f]{64}$", source):
            gate = input_pin({"path": source, "sha256": target.get("source_sha256")}, f"{name}.source")
            if gate:
                gates.append(gate)
        artifacts = target.get("artifacts", [])
        if not artifacts:
            gates.append(f"{name}.artifacts: runtime/configuration evidence pins are required")
        for index, pin in enumerate(artifacts):
            gate = input_pin(pin, f"{name}.artifacts[{index}]")
            if pin.get("role") is None:
                gates.append(f"{name}.artifacts[{index}]: role is required")
            if gate:
                gates.append(gate)
    return gates


def sandbox_snapshot(text, *, name, workspace, run_id, object_id=None, phase=None):
    """Reject replaced objects and apparent Ready without accepted admission."""
    value = json.loads(text)
    if not isinstance(value, dict) or not isinstance(value.get("id"), str) or not value["id"]:
        raise ValueError("sandbox JSON has no object identity")
    if (value.get("name") != name or value.get("workspace") != workspace
            or value.get("labels", {}).get(OWNER_LABEL) != run_id
            or (object_id is not None and value["id"] != object_id)):
        raise ValueError("sandbox identity or ownership differs from this run")
    if phase is not None and value.get("phase") != phase:
        raise ValueError(f"expected {phase}, observed {value.get('phase')}")
    if phase == "Ready":
        conditions = value.get("conditions", [])
        admission = value.get("configuration_admission")
        if (not isinstance(admission, dict) or admission.get("state") != "accepted"
                or not any(c.get("type") == "Ready" and c.get("status") == "True" for c in conditions)):
            raise ValueError("Ready lacks accepted configuration or a true Ready condition")
    return value


def sandbox_page(text):
    value = json.loads(text)
    if (not isinstance(value, dict) or not isinstance(value.get("sandboxes"), list)
            or not isinstance(value.get("next_page_token"), str)
            or any(not isinstance(row, dict) for row in value["sandboxes"])):
        raise ValueError("invalid paginated sandbox list")
    return value["sandboxes"], value["next_page_token"]


def gateway_status(text, target, version):
    """Validate the release's lowercase status and the explicit destination."""
    value = json.loads(text)
    if (not isinstance(value, dict) or value.get("gateway") != target["gateway"]
            or endpoint_key(value.get("server", "")) != endpoint_key(target["endpoint"])
            or value.get("status") != "connected" or value.get("version") != version):
        raise ValueError(f"{target['name']}: gateway status differs from the configured endpoint/version")
    return value


def summarize(values):
    """Match the earlier benchmark's nearest-rank p95; retain full samples."""
    if not values:
        return {"n": 0}
    if any(not math.isfinite(value) or value < 0 for value in values):
        raise ValueError("latencies must be finite nonnegative milliseconds")
    ordered = sorted(values)
    median = statistics.median(ordered)
    return {"n": len(ordered), "median_ms": median,
            "p95_ms": ordered[math.ceil(0.95 * len(ordered)) - 1],
            "min_ms": ordered[0], "max_ms": ordered[-1],
            "mad_ms": statistics.median(abs(value - median) for value in ordered)}


def summaries(cycles, target_names):
    """Exclude warmups and incomplete cycles; never turn errors into timings."""
    return {name: {metric: summarize([cycle["metrics"][metric] for cycle in cycles
                                     if cycle["target"] == name and not cycle["warmup"]
                                     and cycle["status"] == "passed"])
                   for metric in METRICS} for name in target_names}


def prefix(config, target):
    return [config["cli"]["path"], "--gateway", target["gateway"],
            "--gateway-endpoint", target["endpoint"], "--workspace", target["workspace"],
            "--color", "never"]


def sandbox_name(run_id, target_name, round_index):
    """Fit the gateway's 19-byte limit without discarding any naming input."""
    # Hash the full tuple so a shared run-ID prefix cannot merge distinct runs.
    # The fresh pre-create lookup still rejects collisions in this short hash.
    encoded = json.dumps([run_id, target_name, round_index], separators=(",", ":")).encode("utf-8")
    return "asb-" + hashlib.sha256(encoded).hexdigest()[:15]


def create_argv(config, target, name, run_id):
    args = [*prefix(config, target), "sandbox", "create", "--name", name,
            "--from", target["source"], "--policy", target["policy"]["path"],
            "--detach", "--no-tty", "--no-auto-providers", "-o", "json"]
    for key, value in sorted({**target.get("labels", {}), OWNER_LABEL: run_id}.items()):
        args.extend(["--label", f"{key}={value}"])
    return [*args, "--", *config["main_argv"]]


class CommandFailure(RuntimeError):
    pass


class Runner:
    def __init__(self, config, directory, record):
        self.config, self.directory, self.record = config, directory, record
        self.sequence = 0

    def save(self):
        write_json(self.directory / "run.json", self.record)

    def command(self, target, operation, argv):
        """Persist argv before launch and keep raw output even on timeout."""
        self.sequence += 1
        stem = f"commands/{self.sequence:05d}-{target['name']}-{operation}"
        entry = {"operation": operation, "target": target["name"], "argv": argv,
                 "started_at": now(), "status": "running",
                 "stdout_file": stem + ".stdout", "stderr_file": stem + ".stderr"}
        path = self.directory / (stem + ".json")
        write_json(path, entry)
        env = {"HOME": str(Path.home()), "PATH": "/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin",
               "LANG": "C", "OPENSHELL_NO_BROWSER": "1", "OPENSHELL_COLOR": "never",
               **target["environment"]}
        entry["environment"] = env
        started = time.perf_counter_ns()
        process = None
        try:
            with (self.directory / entry["stdout_file"]).open("wb") as out, (self.directory / entry["stderr_file"]).open("wb") as err:
                process = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=out,
                                           stderr=err, env=env, close_fds=True, start_new_session=True)
                try:
                    entry["returncode"] = process.wait(timeout=self.config["command_timeout_seconds"])
                except (subprocess.TimeoutExpired, KeyboardInterrupt) as error:
                    # Only this CLI invocation and its client children share
                    # the new process group. Runtime services are not signalled.
                    try:
                        os.killpg(process.pid, signal.SIGTERM)
                    except ProcessLookupError:
                        pass
                    try:
                        process.wait(timeout=3)
                    except subprocess.TimeoutExpired:
                        os.killpg(process.pid, signal.SIGKILL)
                        process.wait()
                    entry["returncode"] = process.returncode
                    entry["error"] = type(error).__name__
                    raise
            entry["status"] = "passed" if entry["returncode"] == 0 else "failed"
        except BaseException as error:
            entry["status"] = "failed"
            entry["error"] = f"{type(error).__name__}: {error}"
            raise
        finally:
            entry["elapsed_ms"] = (time.perf_counter_ns() - started) / 1e6
            entry["finished_at"] = now()
            for stream in ("stdout", "stderr"):
                output = self.directory / entry[f"{stream}_file"]
                if output.exists():
                    entry[f"{stream}_sha256"] = sha256(output)
            write_json(path, entry)
        if entry["status"] != "passed":
            raise CommandFailure(f"{operation} exited {entry['returncode']}; see {path.name}")
        entry["stdout"] = (self.directory / entry["stdout_file"]).read_text(errors="replace")
        return entry

    def call(self, target, operation, *arguments):
        return self.command(target, operation, [*prefix(self.config, target), *arguments])

    def list_all(self, target):
        rows, seen, token = [], set(), ""
        while True:
            result = self.call(target, "list", "sandbox", "list", "--page-size", "100",
                               "--page-token", token, "-o", "json")
            page, token = sandbox_page(result["stdout"])
            rows.extend(page)
            if not token:
                return rows
            if token in seen:
                raise ValueError("sandbox list repeated a continuation token")
            seen.add(token)

    def observe(self, target, cycle, phase):
        result = self.call(target, "get", "sandbox", "get", cycle["name"], "-o", "json")
        value = sandbox_snapshot(result["stdout"], name=cycle["name"], workspace=target["workspace"],
                                 run_id=self.record["run_id"], object_id=cycle.get("object_id"), phase=phase)
        cycle.setdefault("observations", []).append(value)
        cycle["object_id"] = value["id"]
        self.save()
        return value

    def remove_owned(self, target, cycle):
        """Check owned identity before deletion; the name-based API needs one writer."""
        rows = [row for row in self.list_all(target) if row.get("name") == cycle["name"]]
        if not rows:
            return {"status": "already_absent", "mutation_outcome": "unknown" if cycle.get("create_uncertain") else "observed"}
        if len(rows) != 1:
            raise ValueError("duplicate sandbox name in gateway listing")
        owned = sandbox_snapshot(json.dumps(rows[0]), name=cycle["name"], workspace=target["workspace"],
                                 run_id=self.record["run_id"], object_id=cycle.get("object_id"))
        cycle["object_id"] = owned["id"]
        self.observe(target, cycle, None)
        started = time.perf_counter_ns()
        result = self.call(target, "delete", "sandbox", "delete", cycle["name"])
        deadline = time.monotonic() + self.config["state_timeout_seconds"]
        while True:
            remaining = [row for row in self.list_all(target)
                         if row.get("name") == cycle["name"] or row.get("id") == cycle["object_id"]]
            if not remaining:
                return {"status": "gateway_absence_confirmed", "delete_cli_ms": result["elapsed_ms"],
                        "delete_to_gateway_absence_ms": (time.perf_counter_ns() - started) / 1e6}
            if time.monotonic() >= deadline:
                raise TimeoutError("delete returned but the gateway still lists the object")
            time.sleep(self.config["poll_seconds"])

    def cycle(self, target, round_index, warmup):
        name = sandbox_name(self.record["run_id"], target["name"], round_index)
        cycle = {"name": name, "target": target["name"], "round": round_index,
                 "warmup": warmup, "status": "running", "metrics": {}, "started_at": now()}
        self.record["cycles"].append(cycle)
        self.save()
        attempted = False
        try:
            if any(row.get("name") == name for row in self.list_all(target)):
                raise ValueError("generated sandbox name already exists")
            # The source policy is reread by OpenShell during create. Reject a
            # changed file before admitting another sample from different input.
            gate = input_pin(target["policy"], f"{target['name']}.policy")
            if gate:
                raise ValueError(gate)
            attempted = True
            cycle["create_uncertain"] = True
            started = time.perf_counter_ns()
            result = self.command(target, "create", create_argv(self.config, target, name, self.record["run_id"]))
            created = sandbox_snapshot(result["stdout"], name=name, workspace=target["workspace"],
                                       run_id=self.record["run_id"], phase="Ready")
            cycle["object_id"] = created["id"]
            cycle["create_uncertain"] = False
            cycle["metrics"]["create_cli_ms"] = result["elapsed_ms"]
            self.observe(target, cycle, "Ready")
            cycle["metrics"]["create_to_verified_ready_ms"] = (time.perf_counter_ns() - started) / 1e6
            for stage in ("before_stop", "after_restart"):
                self.observe(target, cycle, "Ready")
                result = self.call(target, "exec-" + stage, "sandbox", "exec", "--name", name,
                                   "--no-tty", "--no-login-shell", "--", *self.config["exec_argv"])
                if result["stdout"] != self.config["exec_stdout"]:
                    raise ValueError("exec output differs from the declared workload result")
                cycle["metrics"]["exec_" + stage + "_ms"] = result["elapsed_ms"]
                if stage == "before_stop":
                    for operation, phase, metric in (("stop", "Stopped", "stop_to_verified_stopped_ms"),
                                                       ("start", "Ready", "start_to_verified_ready_ms")):
                        # The fresh get rejects an observed replacement, but
                        # v0.1.2 cannot make this check atomic with mutation.
                        self.observe(target, cycle, "Ready" if operation == "stop" else "Stopped")
                        started = time.perf_counter_ns()
                        result = self.call(target, operation, "sandbox", operation, name)
                        cycle["metrics"][operation + "_cli_ms"] = result["elapsed_ms"]
                        self.observe(target, cycle, phase)
                        cycle["metrics"][metric] = (time.perf_counter_ns() - started) / 1e6
            cycle["cleanup"] = self.remove_owned(target, cycle)
            if cycle["cleanup"]["status"] != "gateway_absence_confirmed":
                raise ValueError("owned sandbox disappeared before measured deletion")
            for metric in ("delete_cli_ms", "delete_to_gateway_absence_ms"):
                cycle["metrics"][metric] = cycle["cleanup"][metric]
            cycle["status"] = "passed"
        except BaseException as error:
            cycle["status"] = "failed"
            cycle["error"] = f"{type(error).__name__}: {error}"
            if attempted and "cleanup" not in cycle:
                try:
                    cycle["cleanup"] = self.remove_owned(target, cycle)
                except BaseException as cleanup_error:
                    cycle["cleanup"] = {"status": "unresolved", "error": str(cleanup_error)}
            raise
        finally:
            cycle["finished_at"] = now()
            self.save()

    def execute(self):
        """Hold cooperating writer locks before any endpoint call or mutation."""
        with gateway_writer_locks(self.config):
            for target in self.config["targets"]:
                version = self.call(target, "version", "--version")
                if version["stdout"].strip() != self.config["expected_cli_version"]:
                    raise ValueError("CLI version differs from the configured release")
                status = self.call(target, "status", "status", "-o", "json")
                gateway_status(status["stdout"], target, self.config["expected_gateway_version"])
            rng = random.Random(self.config["random_seed"])
            for index in range(self.config["warmups"] + self.config["samples"]):
                targets = list(self.config["targets"])
                rng.shuffle(targets)
                self.record["round_order"].append([target["name"] for target in targets])
                for target in targets:
                    self.cycle(target, index, index < self.config["warmups"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=["plan", "run"])
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True, help="new private result directory")
    args = parser.parse_args()
    config = json.loads(args.config.read_text())
    gates = validate_config(config)
    if args.operation == "run" and gates:
        parser.error("execution inputs are incomplete:\n" + "\n".join(gates))
    args.output.mkdir(mode=0o700, parents=True, exist_ok=False)
    (args.output / "commands").mkdir(mode=0o700)
    record = {"schema_version": 1, "status": "planned", "run_id": uuid.uuid4().hex,
              "started_at": now(), "configuration": config, "execution_gates": gates,
              "config_sha256": sha256(args.config), "harness_sha256": sha256(__file__),
              "host": {"platform": platform.platform(), "machine": platform.machine(), "python": sys.version},
              "cycles": [], "round_order": [], "measurement_scope":
              "One common host CLI route per operation. Timings include client, gateway and runtime work; verified-state metrics also include the confirming get/list calls. Delete absence is gateway metadata evidence, not independent process/UID cleanup proof.",
              "sample_scope": "Successful complete cycles only; warmups and failed cycles retained and excluded from distributions. No automatic ratios or performance claims.",
              "ownership_scope": "Requires dedicated gateways with no other lifecycle writers. Fresh identity reads and cooperating local locks do not make v0.1.2 name-based commands atomic against concurrent replacement.",
              "memory_scope": "No memory or process CPU metric is collected by this harness."}
    record["example_create_argv"] = {target["name"]: create_argv(config, target,
        sandbox_name(record["run_id"], target["name"], 0), record["run_id"])
        for target in config["targets"]}
    runner = Runner(config, args.output, record)
    runner.save()
    if args.operation == "plan":
        print(json.dumps({"status": "planned", "execution_gates": gates, "record": str(args.output / "run.json")}, indent=2))
        return 0
    record["status"] = "running"
    runner.save()
    try:
        runner.execute()
        changed = validate_config(config)
        if changed:
            raise ValueError("inputs changed during measurement: " + "; ".join(changed))
        record["status"] = "passed_lifecycle_measurement"
    except BaseException as error:
        record["status"] = "failed"
        record["error"] = f"{type(error).__name__}: {error}"
    finally:
        record["finished_at"] = now()
        record["summary"] = summaries(record["cycles"], [t["name"] for t in config["targets"]])
        runner.save()
    print(json.dumps({"status": record["status"], "record": str(args.output / "run.json")}, indent=2))
    return 0 if record["status"] == "passed_lifecycle_measurement" else 1


if __name__ == "__main__":
    raise SystemExit(main())
