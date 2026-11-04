#!/usr/bin/env python3
# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Exercise an actual Codex CLI inside the installed native sandbox.

Default mode uses an authenticated Responses fixture on an explicitly selected
private host interface (loopback destinations are intentionally SSRF-blocked). --live uses
the operator's existing Codex login, projects only its access credential to a
temporary OpenShell provider, and gives the workload a provider placeholder.
The host's auth.json, refresh token and user configuration are never uploaded.
Only uniquely named test resources are removed. No operator service restarts.
"""

import argparse
import base64
import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import importlib.util
import ipaddress
import json
import os
from pathlib import Path
import shutil
import signal
import socket
import stat
import sys
import tempfile
import threading
import time
import uuid

sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location(
    "installed_acceptance", Path(__file__).with_name("accept-installed-release.py"))
installed = importlib.util.module_from_spec(spec)
spec.loader.exec_module(installed)

TASK = """Fix calc.py so add(2, 3) returns 5 and add(-2, 3) returns 1.
Run /Library/Developer/CommandLineTools/usr/bin/python3 -m unittest -v.
Work only in the current directory. Do not inspect credentials or environment.
Finish with ALPHA6_AGENT_OK after the tests pass."""
FIX_COMMAND = (
    "printf 'def add(a, b):\\n    return a + b\\n' > calc.py; "
    "/Library/Developer/CommandLineTools/usr/bin/python3 -m unittest -v")


class MockResponses:
    """A small authenticated Responses server with an actual tool/result loop."""

    def __init__(self, secret, host="127.0.0.1"):
        self.secret = secret
        self.requests = 0
        self.tool_result_seen = False
        self.authenticated_requests = 0
        self.unauthorized_requests = 0
        self.tool_names = []
        fixture = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *_args):
                pass  # Never log headers, prompts or credentials.

            def do_POST(self):
                self.connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                length = int(self.headers.get("Content-Length", "0"))
                if not 0 < length <= 4 * 1024 * 1024:
                    self.send_error(400)
                    return
                data = json.loads(self.rfile.read(length))
                if self.headers.get("Authorization") != "Bearer " + fixture.secret:
                    fixture.unauthorized_requests += 1
                    self.send_error(401, "provider credential was not rewritten")
                    return
                fixture.authenticated_requests += 1
                fixture.requests += 1
                inputs = data.get("input", [])
                fixture.tool_result_seen |= any(
                    item.get("type") == "function_call_output" for item in inputs
                    if isinstance(item, dict))
                if fixture.requests > 4:
                    self.send_error(400, "fixture tool loop exceeded its bound")
                    return
                if fixture.tool_result_seen:
                    item = {"id": "msg_alpha6", "type": "message", "role": "assistant",
                            "status": "completed", "content": [
                                {"type": "output_text", "text": "ALPHA6_AGENT_OK", "annotations": []}]}
                else:
                    tools = {tool.get("name"): tool for tool in data.get("tools", [])
                             if tool.get("type") == "function"}
                    fixture.tool_names = sorted(tools)
                    tool_name = next((name for name in ["exec_command", "shell_command", "shell"]
                                      if name in tools), None)
                    if tool_name is None:
                        self.send_error(400, "Codex did not expose a supported command tool")
                        return
                    properties = tools[tool_name].get("parameters", {}).get("properties", {})
                    if "cmd" in properties:
                        arguments = {"cmd": FIX_COMMAND}
                    else:
                        command_type = properties.get("command", {}).get("type")
                        arguments = {"command": ["/bin/sh", "-c", FIX_COMMAND]
                                     if command_type == "array" else FIX_COMMAND}
                    item = {"id": "fc_alpha6", "call_id": "call_alpha6", "type": "function_call",
                            "status": "completed", "name": tool_name,
                            "arguments": json.dumps(arguments)}
                response = {"id": "resp_alpha6_" + str(fixture.requests), "object": "response",
                            "created_at": int(time.time()), "status": "completed", "output": [item],
                            "usage": {"input_tokens": 1, "output_tokens": 1, "total_tokens": 2}}
                events = [
                    ("response.created", {"response": dict(response, status="in_progress", output=[])}),
                    ("response.output_item.added", {"output_index": 0, "item": item}),
                    ("response.output_item.done", {"output_index": 0, "item": item}),
                    ("response.completed", {"response": response}),
                ]
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Connection", "close")
                self.end_headers()
                for sequence, (event, value) in enumerate(events):
                    value.update(type=event, sequence_number=sequence)
                    self.wfile.write((f"event: {event}\ndata: {json.dumps(value)}\n\n").encode())
                    self.wfile.flush()
                self.close_connection = True

        self.server = ThreadingHTTPServer((host, 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *_args):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)


def opaque_id_token():
    def encode(value):
        return base64.urlsafe_b64encode(json.dumps(value).encode()).decode().rstrip("=")
    now = int(time.time())
    return ".".join([encode({"alg": "none", "typ": "JWT"}),
                     encode({"iss": "https://auth.openai.com", "aud": "codex",
                             "sub": "openshell-acceptance", "email": "acceptance@openshell.invalid",
                             "iat": now, "exp": now + 3600}), "placeholder"])


def completed_commands(output):
    """Count successful tool executions, not prompt or completion text."""
    commands = []
    for line in output.splitlines():
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            continue
        item = event.get("item", {})
        if (event.get("type") == "item.completed"
                and item.get("type") == "command_execution"
                and item.get("exit_code") == 0):
            commands.append(item.get("command", ""))
    return commands


def immutable_tool(path):
    canonical = path.resolve(strict=True)
    return canonical.is_file() and all(
        item.stat().st_uid == 0 and not stat.S_IMODE(item.stat().st_mode) & 0o022
        for item in (canonical, *canonical.parents))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bundle", required=True, type=Path)
    parser.add_argument("--output-dir", required=True, type=Path)
    parser.add_argument("--gateway", default="appsandbox")
    parser.add_argument("--workspace", default="default")
    parser.add_argument("--codex-bin", default=shutil.which("codex"), type=Path)
    parser.add_argument("--model", help="required for live OpenAI; mock defaults to gpt-5.5")
    parser.add_argument("--live", action="store_true")
    parser.add_argument("--fixture-host", help="explicit private IPv4 address on this host; mock only")
    parser.add_argument("--auth-file", type=Path, default=Path.home() / ".codex/auth.json")
    args = parser.parse_args()
    if args.live and not args.model:
        parser.error("--live requires an explicit model available to this account and Codex version")
    args.model = args.model or "gpt-5.5"
    if os.getuid() == 0 or not args.codex_bin or not args.codex_bin.is_file():
        parser.error("run as the operator with an installed native Codex binary")
    if not immutable_tool(args.codex_bin):
        parser.error("network qualification requires Codex and all its parent directories to be root-owned and not group/other writable; see docs/workloads.md")
    if not args.live:
        try:
            address = ipaddress.IPv4Address(args.fixture_host or "127.0.0.1")
        except ipaddress.AddressValueError:
            parser.error("--fixture-host must be a private IPv4 address on this host")
        if address.is_loopback or not address.is_private or address.is_unspecified or address.is_link_local:
            parser.error("mock needs --fixture-host with an explicit private, non-loopback host interface")
    args.output_dir.mkdir(parents=True, exist_ok=False)
    args.output_dir.chmod(0o700)
    secret = "alpha6-upstream-" + uuid.uuid4().hex
    account_id = None
    mode = "mock"
    auth = {}
    if args.live:
        auth = json.loads(args.auth_file.read_text())
        secret = auth.get("OPENAI_API_KEY")
        if secret:
            mode = "openai-api"
        else:
            tokens = auth.get("tokens") or {}
            secret = tokens.get("access_token")
            account_id = tokens.get("account_id")
            if not secret or not account_id:
                parser.error("Codex needs an existing API key or ChatGPT login")
            mode = "openai-chatgpt"
    secret_values = [secret, account_id]
    secret_values.extend(value for value in (auth.get("tokens") or {}).values()
                         if isinstance(value, str))
    check = installed.Acceptance(args.bundle.resolve(), args.output_dir.resolve(),
                                 args.gateway, args.workspace, secret_values=secret_values)
    check.receipt.update(suite="codex", provider_mode=mode, model=args.model,
                         codex_script_sha256=installed.sha256(Path(__file__)),
                         codex_binary_sha256=installed.sha256(args.codex_bin.resolve()))
    companion = args.codex_bin.resolve().with_name("codex-code-mode-host")
    if companion.is_file():
        if not immutable_tool(companion):
            parser.error("Codex code-mode host must also have an immutable root-owned path")
        check.receipt["codex_code_mode_host_sha256"] = installed.sha256(companion)
    name = "c-" + uuid.uuid4().hex[:10]
    provider_name = "a6-" + uuid.uuid4().hex[:10]
    profile_created = provider_created = False
    fixture = MockResponses(secret, args.fixture_host) if not args.live else None
    before = None
    check.receipt["owned_resources"] = {"sandbox": name, "provider": provider_name, "profile": provider_name}
    def interrupted(_signum, _frame):
        raise KeyboardInterrupt("qualification interrupted")
    signal.signal(signal.SIGTERM, interrupted)
    try:
        check.verify()
        before = check.names()
        check.receipt["codex_version"] = check.run("codex-version", [str(args.codex_bin), "--version"]).strip()
        if fixture:
            fixture.__enter__()
            host, port = args.fixture_host, fixture.server.server_port
        else:
            host, port = ("chatgpt.com" if account_id else "api.openai.com"), 443
        with tempfile.TemporaryDirectory(prefix="appsandbox-codex-") as temporary:
            stage = Path(temporary)
            policy = stage / "policy.json"
            endpoint = {"host": host, "port": port, "protocol": "rest",
                        "access": "read-write", "enforcement": "enforce"}
            if fixture:
                endpoint["allowed_ips"] = [host]
            policy.write_text(json.dumps({"version": 1,
                "filesystem_policy": {"include_workdir": True, "read_only": ["/"],
                                      "read_write": ["/private", "/dev"]},
                "landlock": {"compatibility": "best_effort"},
                "network_policies": {"acceptance": {"name": "acceptance",
                    "endpoints": [endpoint]}},
                "network_middlewares": {}}))
            check.created[name] = None
            check.openshell("codex-create", "sandbox", "create", "--name", name,
                            "--from", "appsandbox:native", "--policy", policy,
                            "--detach", "--no-tty", "--no-auto-providers",
                            "--label", "openshell.ai/sandbox-attachable=true",
                            "--label", f"openshell.ai/sandbox-attachable-workspace={args.workspace}",
                            "--", "/bin/sleep", "3600")
            uid = int(check.exec("codex-uid", name, "/usr/bin/id", "-u").strip())
            if not 62000 <= uid <= 62999:
                raise RuntimeError("Codex sandbox did not use a dedicated UID")
            check.created[name] = uid
            container = check.exec("codex-workdir", name, "/bin/pwd").strip()
            credential_env = "CODEX_AUTH_ACCESS_TOKEN" if account_id else "OPENAI_API_KEY"
            profile = stage / "profile.json"
            profile.write_text(json.dumps({"id": provider_name, "display_name": "Alpha6 acceptance",
                "description": "Temporary acceptance provider", "category": "agent",
                "inference_capable": True, "credentials": [{"name": "access_token",
                    "env_vars": [credential_env], "required": True,
                    "auth_style": "bearer", "header_name": "authorization"}],
                "discovery": {"credentials": ["access_token"]},
                "endpoints": [endpoint],
                "binaries": [str(args.codex_bin.resolve())]}))
            profile_created = True
            check.openshell("codex-profile", "provider", "profile", "import", "-f", profile)
            provider_created = True
            environment = os.environ.copy()
            environment[credential_env] = secret
            check.openshell("codex-provider", "provider", "create", "--name", provider_name,
                            "--type", provider_name, "--credential", credential_env, env=environment)
            check.openshell("codex-attach", "sandbox", "provider", "attach", name, provider_name, "--wait")
            for filename, content in {
                "calc.py": "def add(a, b):\n    return a - b\n",
                "test_calc.py": "import unittest\nfrom calc import add\nclass Addition(unittest.TestCase):\n    def test_add(self):\n        self.assertEqual(add(2, 3), 5)\n        self.assertEqual(add(-2, 3), 1)\n",
            }.items():
                path = stage / filename
                path.write_text(content)
                check.openshell("codex-project-upload", "sandbox", "upload", name, path, filename)
            # The client sees only a managed placeholder. Verify that before
            # constructing its local auth file, without publishing either value.
            placeholder = check.exec("codex-credential-projection", name,
                                     "/usr/bin/printenv", credential_env).strip()
            if not placeholder or placeholder == secret:
                raise RuntimeError("Provider projection omitted its placeholder or exposed the upstream credential")
            if account_id:
                auth_document = {"auth_mode": "chatgpt", "OPENAI_API_KEY": None,
                    "tokens": {"id_token": opaque_id_token(), "access_token": placeholder,
                               "refresh_token": "gateway-managed-refresh-token", "account_id": account_id},
                    "last_refresh": datetime.datetime.now(datetime.timezone.utc).isoformat()}
            else:
                auth_document = {"auth_mode": "apikey", "OPENAI_API_KEY": placeholder}
            projected_auth = stage / "projected-auth.json"
            projected_auth.write_text(json.dumps(auth_document))
            projected_auth.chmod(0o600)
            check.exec("codex-auth-directory", name, "/bin/mkdir", "-p", ".codex")
            check.openshell("codex-auth-upload", "sandbox", "upload", name, projected_auth, ".codex/auth.json")
            check.exec("codex-auth-permissions", name, "/bin/chmod", "600", ".codex/auth.json")
            help_output = check.exec("codex-help", name, args.codex_bin.resolve(), "exec", "--help")
            command = [str(args.codex_bin.resolve()), "exec", "--ephemeral",
                       "--skip-git-repo-check", "--sandbox", "danger-full-access", "--json",
                       "-c", 'approval_policy="never"', "-c", 'model_reasoning_effort="low"',
                       "--model", args.model]
            for flag in ("--ignore-user-config", "--ignore-rules"):
                if flag in help_output:
                    command.append(flag)
            if fixture:
                command.extend(["-c", 'model_provider="alpha6_fixture"',
                    "-c", 'model_providers.alpha6_fixture.name="Alpha6 fixture"',
                    "-c", f'model_providers.alpha6_fixture.base_url="http://{host}:{port}/v1"',
                    "-c", 'model_providers.alpha6_fixture.wire_api="responses"',
                    "-c", 'model_providers.alpha6_fixture.env_key="OPENAI_API_KEY"'])
            output = check.exec("codex-agent", name, "/usr/bin/env",
                                f"CODEX_HOME={container}/.codex", *command, TASK)
            if "ALPHA6_AGENT_OK" not in output:
                raise RuntimeError("Codex did not finish the requested task")
            check.exec("codex-independent-tests", name,
                       "/Library/Developer/CommandLineTools/usr/bin/python3", "-m", "unittest", "-v")
            if fixture and not (fixture.tool_result_seen and fixture.authenticated_requests >= 2):
                raise RuntimeError("Codex did not complete an authenticated streamed tool/result loop")
            commands = completed_commands(output)
            if not commands:
                raise RuntimeError("Codex did not report a successful command execution")
            check.receipt.update(result="passed", uid=uid, credential_placeholder_verified=True,
                                 tool_result_loop_verified=True, completed_commands=len(commands))
            if fixture:
                replacement = "alpha6-rotated-" + uuid.uuid4().hex
                check.secret_values = (replacement, *check.secret_values)
                environment[credential_env] = replacement
                check.openshell("codex-rotate", "provider", "update", provider_name,
                                "--credential", credential_env, "--wait", env=environment)
                fixture.secret = replacement
                fixture.requests = 0
                fixture.tool_result_seen = False
                next_placeholder = check.exec("codex-rotated-projection", name,
                                             "/usr/bin/printenv", credential_env).strip()
                if not next_placeholder or next_placeholder in (secret, replacement):
                    raise RuntimeError("Rotated provider did not project a safe placeholder")
                projected_auth.write_text(json.dumps({"auth_mode": "apikey", "OPENAI_API_KEY": next_placeholder}))
                check.openshell("codex-rotated-auth", "sandbox", "upload", name, projected_auth, ".codex/auth.json")
                check.exec("codex-break-again", name, "/bin/sh", "-c",
                           "printf 'def add(a, b):\\n    return a - b\\n' > calc.py")
                output = check.exec("codex-agent-rotated", name, "/usr/bin/env",
                                    f"CODEX_HOME={container}/.codex", *command, TASK)
                if not completed_commands(output) or not fixture.tool_result_seen:
                    raise RuntimeError("Rotated credential did not complete a fresh tool loop")
                check.exec("codex-rotated-tests", name,
                           "/Library/Developer/CommandLineTools/usr/bin/python3", "-m", "unittest", "-v")
                authenticated_before = fixture.authenticated_requests
                check.openshell("codex-detach", "sandbox", "provider", "detach", name, provider_name, "--wait")
                output = check.exec("codex-stale-placeholder", name, "/usr/bin/env",
                                    f"CODEX_HOME={container}/.codex", f"{credential_env}={next_placeholder}",
                                    *command, TASK, expected_failure=True)
                denied_by_policy = "403" in output and "policy_denied" in output
                denied_by_upstream = "401" in output and fixture.unauthorized_requests > 0
                if (fixture.authenticated_requests != authenticated_before
                        or not (denied_by_policy or denied_by_upstream)):
                    raise RuntimeError("Revocation did not reject a client retaining the old placeholder")
                check.receipt.update(credential_rotation_verified=True, credential_revocation_verified=True)
                check.receipt["fixture_authenticated_requests"] = fixture.authenticated_requests
    except BaseException as error:
        check.receipt.update(result="failed", error=check.redact(str(error)))
        raise
    finally:
        try:
            check.cleanup()
            if provider_created:
                check.openshell("codex-provider-delete", "provider", "delete", provider_name, missing_ok=True)
            if profile_created:
                check.openshell("codex-profile-delete", "provider", "profile", "delete", provider_name, missing_ok=True)
            if before is not None and not before.issubset(check.names()):
                raise RuntimeError("A preexisting sandbox disappeared")
            check.receipt["cleanup_complete"] = True
        except Exception as error:
            check.receipt.update(result="failed", cleanup_error=check.redact(str(error)))
            raise
        finally:
            if fixture:
                fixture.__exit__()
            check.receipt["finished_at"] = datetime.datetime.now(datetime.timezone.utc).isoformat()
            check.save()
            print("Receipt:", check.output / "receipt.json", flush=True)


if __name__ == "__main__":
    main()
