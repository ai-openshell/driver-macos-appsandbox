#!/usr/bin/env python3
# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""A read-only MCP Streamable HTTP fixture for the native proxy example."""

import argparse
from http.server import BaseHTTPRequestHandler, HTTPServer
import ipaddress
import json


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def respond(self, status, value=None):
        body = b"" if value is None else json.dumps(value).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        self.connection.settimeout(10)
        if self.path != "/mcp":
            self.respond(404)
            return
        # This command-line fixture has no browser clients or cross-origin API.
        if self.headers.get("Origin") is not None:
            self.respond(403)
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if not 0 < length <= 4096:
                raise ValueError("invalid body length")
            request = json.loads(self.rfile.read(length))
            if not isinstance(request, dict) or request.get("jsonrpc") != "2.0":
                raise ValueError("expected one JSON-RPC request")
            params = request.get("params", {})
            if not isinstance(params, dict):
                raise ValueError("expected named parameters")
        except (ValueError, TimeoutError):
            self.respond(400)
            return
        method = request.get("method")
        if method == "initialize":
            if params.get("protocolVersion") != "2025-03-26":
                self.respond(400)
                return
            result = {"protocolVersion": "2025-03-26", "capabilities": {"tools": {}},
                      "serverInfo": {"name": "appsandbox-mcp-example", "version": "1.0"}}
        else:
            if self.headers.get("MCP-Protocol-Version") != "2025-03-26":
                self.respond(400)
                return
            if method == "notifications/initialized" and "id" not in request:
                self.respond(202)
                return
            if method == "tools/list":
                result = {"tools": [
                    {"name": name, "description": description,
                     "inputSchema": {"type": "object", "properties": {},
                                     "additionalProperties": False}}
                    for name, description in (
                        ("read_status", "Return the fixture's fixed status."),
                        ("echo", "Return a fixed message; the example policy denies this tool."))]}
            elif method == "tools/call" and params.get("name") in ("read_status", "echo"):
                name = params["name"]
                print(f"received tools/call {name}", flush=True)
                text = "MCP_STATUS_OK" if name == "read_status" else "ECHO_REACHED_SERVER"
                result = {"content": [{"type": "text", "text": text}], "isError": False}
            else:
                self.respond(200, {"jsonrpc": "2.0", "id": request.get("id"),
                                   "error": {"code": -32601, "message": "Method or tool not found"}})
                return
        self.respond(200, {"jsonrpc": "2.0", "id": request.get("id"), "result": result})


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", required=True, help="private non-loopback IPv4 address on this Mac")
    parser.add_argument("--port", type=int, default=18791)
    args = parser.parse_args()
    try:
        address = ipaddress.IPv4Address(args.host)
    except ipaddress.AddressValueError:
        parser.error("--host must be a private non-loopback IPv4 address on this Mac")
    if not address.is_private or address.is_loopback or address.is_link_local or address.is_unspecified:
        parser.error("--host must be a private non-loopback IPv4 address on this Mac")
    if not 1024 <= args.port <= 65535:
        parser.error("--port must be between 1024 and 65535")
    with HTTPServer((str(address), args.port), Handler) as server:
        print(f"MCP fixture listening on http://{address}:{args.port}/mcp", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
