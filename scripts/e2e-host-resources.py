#!/usr/bin/env python3
# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Opt-in installed host-path and service qualification on an idle gateway.

Temporarily runs separate operator LaunchAgent definitions with matching
attachment gates. Original definitions/configuration are never edited. Requires
all existing sandboxes Stopped; restores normal services after test cleanup.
"""

import argparse
import contextlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import importlib.util
import json
import os
from pathlib import Path
import plistlib
import re
import shlex
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
import uuid

sys.dont_write_bytecode = True
SPEC = importlib.util.spec_from_file_location(
    "installed_acceptance", Path(__file__).with_name("accept-installed-release.py"))
installed = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(installed)


def free_port():
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


def enable_test_gates(text):
    def change(section, key, before, after):
        nonlocal text
        pattern = r"(?ms)(^\[" + re.escape(section) + r"\]\n[^\[]*?^" + key + r"[ \t]*=[ \t]*)" + before + r"[ \t]*$"
        text, count = re.subn(pattern, lambda match: match[1] + after, text)
        if count != 1:
            raise ValueError("Normal operator configuration does not have the expected restrictive gates")
    change("openshell.drivers.appsandbox", "allow_driver_config", "false", "true")
    change("openshell.drivers.appsandbox.resource_admission", "enabled", "true", "false")
    return text


def wait_gateway(check):
    deadline = time.monotonic() + 60
    while True:
        try:
            check.openshell("profile-status", "status")
            return
        except RuntimeError:
            if time.monotonic() >= deadline:
                raise
            time.sleep(2)


@contextlib.contextmanager
def test_profile(check):
    domain = f"gui/{os.getuid()}"
    original = {component: Path.home() / f"Library/LaunchAgents/com.nvidia.openshell.appsandbox.{component}.plist"
                for component in ("driver", "gateway")}
    hashes = {str(path): installed.sha256(path) for path in original.values()}
    definitions = {component: plistlib.loads(path.read_bytes()) for component, path in original.items()}
    driver = definitions["driver"]["ProgramArguments"]
    offset = driver.index("--resource-admission-config") + 1
    admission = json.loads(driver[offset])
    if admission.get("allow_driver_config") is not False or admission["resource_admission"]["enabled"] is not True:
        raise ValueError("Normal driver must have restrictive attachment gates")
    admission["allow_driver_config"] = True
    admission["resource_admission"]["enabled"] = False
    driver[offset] = json.dumps(admission)
    gateway = definitions["gateway"]["ProgramArguments"]
    offset = gateway.index("--config") + 1
    config = Path(gateway[offset])
    hashes[str(config)] = installed.sha256(config)
    selected = check.output / "attachment-gateway.toml"
    selected.write_text(enable_test_gates(config.read_text()))
    gateway[offset] = str(selected)
    profiles = {}
    for component, definition in definitions.items():
        if definition["Label"] != f"com.nvidia.openshell.appsandbox.{component}":
            raise ValueError("Unexpected operator LaunchAgent label")
        profiles[component] = check.output / f"attachment-{component}.plist"
        profiles[component].write_bytes(plistlib.dumps(definition))
    check.receipt.update(normal_config_sha256=hashes, operator_profile_restored=False,
                         attachment_profile_sha256=installed.sha256(selected))
    check.save()
    changed = False
    try:
        changed = True
        for component in ("gateway", "driver"):
            check.run("profile-stop-" + component, ["/bin/launchctl", "bootout",
                      f"{domain}/com.nvidia.openshell.appsandbox.{component}"])
        for component in ("driver", "gateway"):
            check.run("profile-start-" + component, ["/bin/launchctl", "bootstrap", domain, str(profiles[component])])
        wait_gateway(check)
        yield
    finally:
        # Retained configured resources must be cleaned before disabling their
        # admission gates. A failed cleanup leaves this explicit profile and
        # its receipt available for recovery, rather than invalidating records.
        if changed and not check.created:
            for path, digest in hashes.items():
                if installed.sha256(Path(path)) != digest:
                    raise RuntimeError("Operator configuration changed during qualification; reconcile before restoring")
            for component in ("gateway", "driver"):
                subprocess.run(["/bin/launchctl", "bootout",
                                f"{domain}/com.nvidia.openshell.appsandbox.{component}"],
                               capture_output=True, timeout=30)
            for component in ("driver", "gateway"):
                check.run("restore-" + component, ["/bin/launchctl", "bootstrap", domain, str(original[component])])
            wait_gateway(check)
            check.receipt["operator_profile_restored"] = True
        elif changed:
            check.receipt["operator_action_required"] = "Clean owned test resources before restoring the normal LaunchAgents listed in normal_config_sha256"
        check.save()


def get(url):
    # This is operator-side traffic to the explicit local forward, not proxy
    # traffic from the workload. Ignore ambient operator HTTP proxy variables.
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(url, timeout=3) as response:
        return response.read().decode()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bundle", required=True, type=Path)
    parser.add_argument("--output-dir", required=True, type=Path)
    parser.add_argument("--allow-host-attachments", required=True, action="store_true")
    parser.add_argument("--gateway", default="appsandbox")
    parser.add_argument("--workspace", default="default")
    args = parser.parse_args()
    if os.getuid() == 0:
        parser.error("run as the logged-in operator")
    args.output_dir.mkdir(parents=True, exist_ok=False)
    args.output_dir.chmod(0o700)
    check = installed.Acceptance(args.bundle.resolve(), args.output_dir.resolve(), args.gateway, args.workspace)
    check.receipt.update(suite="host-resources", resource_script_sha256=installed.sha256(Path(__file__)))
    name = "h-" + uuid.uuid4().hex[:12]
    before = None
    forward = None
    server = None
    def interrupted(_signum, _frame):
        raise KeyboardInterrupt("qualification interrupted")
    signal.signal(signal.SIGTERM, interrupted)
    try:
        check.verify()
        before = check.names()
        for existing in before:
            check.phase(existing, "Stopped")
        with tempfile.TemporaryDirectory(prefix="appsandbox-host-", dir="/Users/Shared") as temporary:
            host = Path(temporary)
            host.chmod(0o755)
            readonly, writable = host / "ro", host / "rw"
            readonly.mkdir(mode=0o755)
            # DAC deliberately permits writes here: refusal must come from
            # the signed read-only mapping rather than Unix mode bits.
            readonly.chmod(0o777)
            writable.mkdir(mode=0o777)
            writable.chmod(0o777)
            (readonly / "input").write_text("READ_ONLY_SOURCE")
            (readonly / "input").chmod(0o666)
            service_port, local_port, rejected_port = free_port(), free_port(), free_port()
            options = {"appsandbox": {"service_ports": [service_port], "allow_host_network_services": True,
                "mounts": [{"source": str(readonly), "destination": "source-ro", "read_only": True},
                           {"source": str(writable), "destination": "source-rw", "read_only": False}]}}
            # Avoid http.server's unrelated system MIME-database reads. The
            # fixture tests an admitted TCP service, not host file discovery.
            service_code = """from http.server import BaseHTTPRequestHandler, HTTPServer
import sys, threading
class Service(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b'FORWARD_OK')
        if self.path == '/__stop':
            threading.Thread(target=self.server.shutdown, daemon=True).start()
server = HTTPServer(('127.0.0.1', int(sys.argv[1])), Service)
server.serve_forever()
server.server_close()
"""
            service_command = ("/Library/Developer/CommandLineTools/usr/bin/python3 -c "
                               + shlex.quote(service_code) + " " + str(service_port))
            with test_profile(check):
                try:
                    check.created[name] = None
                    check.openshell("attachment-create", "sandbox", "create", "--name", name,
                        "--from", "appsandbox:native", "--policy", check.bundle / "deploy/native-policy.yaml",
                        "--driver-config-json", json.dumps(options), "--detach", "--no-tty", "--no-auto-providers",
                        "--", "/bin/sh", "-c",
                        f"{service_command} </dev/null >service.log 2>&1 & echo $! >service.pid; exec /bin/sleep 3600")
                    uid = int(check.exec("attachment-uid", name, "/usr/bin/id", "-u").strip())
                    if not 62000 <= uid <= 62999:
                        raise RuntimeError("Host-resource fixture did not use a dedicated UID")
                    check.created[name] = uid
                    if check.exec("readonly-read", name, "/bin/cat", "source-ro/input") != "READ_ONLY_SOURCE":
                        raise RuntimeError("Read-only path mapping lost its source data")
                    check.exec("readonly-refuse-write", name, "/bin/sh", "-c",
                               "printf CHANGED > source-ro/input", expected_failure=True)
                    if (readonly / "input").read_text() != "READ_ONLY_SOURCE":
                        raise RuntimeError("Read-only source changed")
                    check.exec("writable-write", name, "/bin/sh", "-c", "umask 022; printf WRITTEN > source-rw/output")
                    if (writable / "output").read_text() != "WRITTEN":
                        raise RuntimeError("Writable mapping did not update its host source")
                    check.openshell("attachment-stop", "sandbox", "stop", name)
                    check.openshell("attachment-start", "sandbox", "start", name)
                    if int(check.exec("mapping-restart-uid", name, "/usr/bin/id", "-u")) != uid:
                        raise RuntimeError("Restart changed the mapped account")
                    if check.exec("mapping-restart-data", name, "/bin/cat", "source-rw/output") != "WRITTEN":
                        raise RuntimeError("Restart lost the path mapping")
                    check.exec("service-probe-file", name, "/bin/sh", "-c", "printf FORWARD_OK > probe")
                    deadline = time.monotonic() + 15
                    while True:
                        try:
                            if get(f"http://127.0.0.1:{service_port}/probe") == "FORWARD_OK":
                                break
                        except (OSError, urllib.error.URLError):
                            pass
                        if time.monotonic() > deadline:
                            check.exec("service-diagnostic", name, "/bin/cat", "service.log")
                            raise RuntimeError("Service positive control did not become ready")
                        time.sleep(0.25)
                    forward_out = (check.output / "forward.out").open("w")
                    forward_err = (check.output / "forward.err").open("w")
                    try:
                        forward = subprocess.Popen([check.cli, "--gateway", check.gateway, "--workspace", check.workspace,
                            "forward", "service", name, "--target-port", str(service_port), "--local", f"127.0.0.1:{local_port}"],
                            stdout=forward_out, stderr=forward_err)
                        deadline = time.monotonic() + 30
                        while True:
                            try:
                                if get(f"http://127.0.0.1:{local_port}/probe") == "FORWARD_OK":
                                    break
                            except (OSError, urllib.error.URLError):
                                pass
                            if forward.poll() is not None or time.monotonic() > deadline:
                                check.exec("service-diagnostic", name, "/bin/cat", "service.log")
                                raise RuntimeError("Admitted forward failed; see forward.err")
                            time.sleep(0.5)
                        check.openshell("unadmitted-forward", "forward", "service", name,
                            "--target-port", str(free_port()), "--local", f"127.0.0.1:{rejected_port}", expected_failure=True)
                        with socket.socket() as client:
                            if client.connect_ex(("127.0.0.1", rejected_port)) == 0:
                                raise RuntimeError("Unadmitted target left a listener")
                        if get(f"http://127.0.0.1:{service_port}/__stop") != "FORWARD_OK":
                            raise RuntimeError("Service did not accept its application-level shutdown")
                        class OperatorServer(BaseHTTPRequestHandler):
                            hits = 0
                            def log_message(self, *_args):
                                pass
                            def do_GET(self):
                                OperatorServer.hits += 1
                                self.send_response(200)
                                self.end_headers()
                                self.wfile.write(b"WRONG_UID")
                        # Darwin can retain the former UID's TCP ownership
                        # through TIME_WAIT. Wait for normal port release before
                        # testing a replacement UID; do not override it as root.
                        deadline = time.monotonic() + 60
                        while True:
                            try:
                                server = ThreadingHTTPServer(("127.0.0.1", service_port), OperatorServer)
                                break
                            except OSError:
                                if time.monotonic() > deadline:
                                    raise
                                time.sleep(0.1)
                        thread = threading.Thread(target=server.serve_forever, daemon=True)
                        thread.start()
                        if get(f"http://127.0.0.1:{service_port}/probe") != "WRONG_UID":
                            raise RuntimeError("Replacement listener positive control failed")
                        OperatorServer.hits = 0
                        if forward.poll() is not None:
                            raise RuntimeError("Forward exited before the UID replacement test")
                        try:
                            get(f"http://127.0.0.1:{local_port}/probe")
                        except (OSError, urllib.error.URLError):
                            pass
                        else:
                            raise RuntimeError("Forward reached a replacement listener owned by the operator")
                        if OperatorServer.hits:
                            raise RuntimeError("Forward delivered a request to the wrong UID")
                        check.receipt.update(result="passed", uid=uid, mapped_readonly=True, mapped_writable=True,
                            restart_mapping_preserved=True, admitted_forward=True, unadmitted_target_refused=True,
                            replacement_listener_uid_refused=True)
                    finally:
                        if forward:
                            forward.terminate()
                            forward.wait(timeout=15)
                            forward = None
                        forward_out.close()
                        forward_err.close()
                finally:
                    if server:
                        server.shutdown()
                        server.server_close()
                    check.cleanup()
    except BaseException as error:
        check.receipt.update(result="failed", error=str(error))
        raise
    finally:
        try:
            if before is not None and not before.issubset(check.names()):
                raise RuntimeError("A preexisting sandbox disappeared")
        finally:
            check.save()
            print("Receipt:", check.output / "receipt.json", flush=True)


if __name__ == "__main__":
    main()
