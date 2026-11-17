#!/bin/sh
# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0
set -eu

if [ "$#" -ne 1 ] || [ -z "${http_proxy:-}" ]; then
    echo 'Run inside an appsandbox:native sandbox: /bin/sh client.sh http://PRIVATE_IP:18791/mcp' >&2
    exit 1
fi
url=$1

request() {
    label=$1
    expected_status=$2
    body=$3
    # Ignore NO_PROXY exclusions so even the private fixture uses the mediated proxy.
    response=$(/usr/bin/curl --silent --show-error --connect-timeout 5 --max-time 15 \
        --noproxy '' --proto '=http' \
        -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' \
        -H 'MCP-Protocol-Version: 2025-03-26' --data-raw "$body" \
        --write-out '\n%{http_code}' "$url")
    status=$(printf '%s\n' "$response" | /usr/bin/tail -n 1)
    printf '%s: HTTP %s\n%s\n' "$label" "$status" "$response"
    if [ "$status" != "$expected_status" ]; then
        echo "Expected HTTP $expected_status for $label" >&2
        exit 1
    fi
}

request initialize 200 '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"appsandbox-curl-example","version":"1.0"}}}'
request initialized 202 '{"jsonrpc":"2.0","method":"notifications/initialized"}'
request list 200 '{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}'
request allowed 200 '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"read_status","arguments":{}}}'
case "$response" in
    *MCP_STATUS_OK*) ;;
    *) echo 'The allowed tool did not return MCP_STATUS_OK' >&2; exit 1 ;;
esac
request denied 403 '{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"echo","arguments":{}}}'
case "$response" in
    *ECHO_REACHED_SERVER*) echo 'The denied tool reached the fixture' >&2; exit 1 ;;
esac
echo MCP_POLICY_OK
